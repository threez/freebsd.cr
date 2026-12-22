# Branch coverage for the service and privsep code, by source instrumentation.
#
# Crystal has no coverage mode, and the services run in forked, sandboxed and
# re-exec'd children, so counters in the spec process would miss them. This tool
# copies the repo, rewrites the chosen files so that every branch records a hit
# in a MAP_SHARED, file-backed byte map (any process, also after `cap_enter`
# and `execve`, writes into the same map), and reads the map back as a report.
#
#   crystal run tools/branch_cov.cr -- instrument DEST_DIR src/freebsd/services src/freebsd/privsep
#   (cd DEST_DIR && crystal spec -D without_mt spec/services/...)
#   crystal run tools/branch_cov.cr -- report DEST_DIR [--uncovered] [FILE_FILTER]
#
# Branches counted: method entry, `if`/`unless`/ternary arms (also the implicit
# else), `case` arms and else, `while`/`until` bodies, block bodies, `rescue`
# and `ensure` bodies, and the right side of `&&` / `||`.
require "compiler/crystal/syntax"
require "file_utils"

class Cov < Crystal::Transformer
  getter sites = [] of {String, Int32, String}
  property file = ""

  private def hit(node : Crystal::ASTNode, kind : String) : Crystal::ASTNode
    id = @sites.size
    @sites << {@file, node.location.try(&.line_number) || 0, kind}
    Crystal::Call.new(Crystal::Path.global(["BranchCov"]), "hit", [Crystal::NumberLiteral.new(id.to_s, :i32)] of Crystal::ASTNode)
  end

  private def wrap(body : Crystal::ASTNode?, at : Crystal::ASTNode, kind : String) : Crystal::ASTNode
    h = hit(at, kind)
    body = Crystal::NilLiteral.new if body.nil? || body.is_a?(Crystal::Nop)
    seq = Crystal::Expressions.new([h, body] of Crystal::ASTNode)
    seq.keyword = Crystal::Expressions::Keyword::Begin # `begin ... end`: valid in ternaries and after && / ||
    seq
  end

  # Calls whose block is a macro DSL (`Privsep.service Api do rpc ... end`):
  # the macro reads the block's AST, so it is left alone.
  DSL_MACROS = {"service", "define"}

  def transform(node : Crystal::Call)
    return node if node.block && DSL_MACROS.includes?(node.name)
    super
  end

  def transform(node : Crystal::Def)
    node = super
    return node if node.abstract? || node.body.is_a?(Crystal::Nop)
    node.body = wrap(node.body, node, "def #{node.name}")
    node
  end

  # ToS drops the parentheses of `(a = b) ? x : y`; keep conditions grouped.
  private def group(cond : Crystal::ASTNode) : Crystal::ASTNode
    seq = Crystal::Expressions.new([cond] of Crystal::ASTNode)
    seq.keyword = Crystal::Expressions::Keyword::Paren
    seq
  end

  def transform(node : Crystal::If)
    node = super
    node.cond = group(node.cond)
    node.then = wrap(node.then, node.then.location ? node.then : node, "if-then")
    node.else = wrap(node.else, node.else.location ? node.else : node, "if-else")
    node
  end

  def transform(node : Crystal::Unless)
    node = super
    node.cond = group(node.cond)
    node.then = wrap(node.then, node.then.location ? node.then : node, "unless-then")
    node.else = wrap(node.else, node.else.location ? node.else : node, "unless-else")
    node
  end

  def transform(node : Crystal::Case)
    node = super
    node.whens.each do |arm|
      arm.body = wrap(arm.body, arm, "when")
    end
    node.else = wrap(node.else, node, "case-else") unless node.exhaustive?
    node
  end

  def transform(node : Crystal::While)
    node = super
    node.cond = group(node.cond)
    node.body = wrap(node.body, node, "while-body")
    node
  end

  def transform(node : Crystal::Block)
    node = super
    node.body = wrap(node.body, node, "block")
    node
  end

  def transform(node : Crystal::And)
    node = super
    node.right = wrap(node.right, node.right, "and-rhs")
    node
  end

  def transform(node : Crystal::Or)
    node = super
    node.right = wrap(node.right, node.right, "or-rhs")
    node
  end

  def transform(node : Crystal::ExceptionHandler)
    node = super
    node.rescues.try &.each { |handler| handler.body = wrap(handler.body, handler, "rescue") }
    node.else = wrap(node.else, node, "begin-else") if node.else
    node
  end
end

RUNTIME = <<-CR
  require "c/sys/mman"
  require "c/fcntl"

  # Coverage map: one byte per site, in a file mapped MAP_SHARED, so forked and
  # exec'd processes all write the same bytes. A literal-initialized class
  # variable, nothing lazy: graph children fork before the runtime's initializers ran, and a
  # sandboxed child can no longer open the file (it then records nothing).
  module BranchCov
    PATH  = %PATH%
    SITES = %SITES%
    @@addr = 0_u64 # a literal: statically initialized, no lazy init guard

    def self.open_map : Nil
      fd = LibC.open(PATH, LibC::O_RDWR)
      return if fd < 0
      p = LibC.mmap(nil, SITES, LibC::PROT_READ | LibC::PROT_WRITE, LibC::MAP_SHARED, fd, 0)
      LibC.close(fd)
      @@addr = p.address unless p.address == ~0_u64
    end

    @[AlwaysInline]
    def self.hit(id : Int32) : Nil
      open_map if @@addr == 0_u64
      Pointer(UInt8).new(@@addr)[id] = 1_u8 unless @@addr == 0_u64
      nil
    end
  end

  BranchCov.open_map
  CR

def instrument(root : String, dest : String, dirs : Array(String))
  FileUtils.rm_rf(dest)
  FileUtils.mkdir_p(File.dirname(dest))
  Process.run("cp", ["-R", root, dest]).success? || abort("cp failed")
  cov = Cov.new
  count = 0
  dirs.each do |dir|
    Dir.glob(File.join(dest, dir, "**", "*.cr")).sort.each do |path|
      rel = path.sub(dest + "/", "")
      src = File.read(path)
      cov.file = rel
      begin
        ast = Crystal::Parser.parse(src)
        new = ast.transform(cov)
      rescue ex
        STDERR.puts "skip #{rel}: #{ex.message}"
        next
      end
      runtime = Path[dest, "cov_runtime"].relative_to(Path[File.dirname(path)])
      # ToS prints the restriction `T?.class` as `T | ::Nil.class`, which is a
      # different overload; restore the grouping.
      text = new.to_s.gsub(/([A-Za-z_][\w:]*) \| ::Nil\.class/, "(\\1 | ::Nil).class")
      File.write(path, "require \"./#{runtime}\"\n#{text}\n")
      count += 1
    end
  end
  File.open(File.join(dest, "cov.map"), "w") { |file| file.write(Bytes.new([cov.sites.size, 1].max)) }
  File.write(File.join(dest, "cov_runtime.cr"),
    RUNTIME.gsub("%PATH%", File.join(dest, "cov.map").inspect).gsub("%SITES%", [cov.sites.size, 1].max.to_s))
  File.write(File.join(dest, "cov.sites"), cov.sites.map { |site| "#{site[0]}\t#{site[1]}\t#{site[2]}" }.join("\n"))
  puts "instrumented #{count} files, #{cov.sites.size} branches"
end

def report(dest : String, only_uncovered : Bool, filter : String?)
  map = File.read(File.join(dest, "cov.map")).to_slice
  sites = File.read_lines(File.join(dest, "cov.sites")).map(&.split('\t'))
  by_file = Hash(String, Array({Int32, String, Bool})).new { |hash, key| hash[key] = [] of {Int32, String, Bool} }
  sites.each_with_index do |site, index|
    next if filter && !site[0].includes?(filter)
    by_file[site[0]] << {site[1].to_i, site[2], map[index] == 1}
  end
  total = hit = 0
  by_file.each do |file, branches|
    covered = branches.count(&.[2])
    total += branches.size
    hit += covered
    printf("%6.1f%%  %4d/%-4d %s\n", 100.0 * covered / branches.size, covered, branches.size, file)
    if only_uncovered
      branches.reject(&.[2]).sort_by!(&.[0]).each { |branch| puts "          #{file}:#{branch[0]}  #{branch[1]}" }
    end
  end
  printf("%6.1f%%  %4d/%-4d TOTAL\n", total == 0 ? 0.0 : 100.0 * hit / total, hit, total)
end

case ARGV[0]?
when "instrument"
  instrument(Dir.current, File.expand_path(ARGV[1]), ARGV[2..])
when "report"
  rest = ARGV[2..]
  report(File.expand_path(ARGV[1]), rest.includes?("--uncovered"), rest.find { |a| !a.starts_with?("--") })
else
  abort "usage: branch_cov instrument OUT DIR... | report OUT [--uncovered] [FILTER]"
end
