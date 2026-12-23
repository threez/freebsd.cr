require "random/secure"

module FreeBSD
  # Password hashes from crypt(3) (libcrypt): what `passwd:` of a
  # cloud-config user and a hashed `chpasswd` password expect. Replaces
  # `openssl passwd -6`.
  module Crypt
    # The crypt(3) salt alphabet.
    SALT_CHARS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    # `$6$salt$hash`, SHA-512 crypt. A random 16 character *salt* is used
    # unless given; *rounds* adds `rounds=N` (1000 to 999999999, default
    # of crypt(3) is 5000).
    def self.sha512(password : String, salt : String? = nil, *, rounds : Int32? = nil) : String
      salt ||= random_salt
      unless salt.matches?(/\A[.\/0-9A-Za-z]{1,16}\z/)
        raise Error.new("SHA-512 salt must be 1 to 16 characters of [./0-9A-Za-z]: #{salt.inspect}")
      end
      if rounds && !(1000..999_999_999).includes?(rounds)
        raise Error.new("rounds out of range 1000..999999999: #{rounds}")
      end
      setting = rounds ? "$6$rounds=#{rounds}$#{salt}" : "$6$#{salt}"
      crypt(password, setting)
    end

    # A random SHA-512 salt (16 characters).
    def self.random_salt(size : Int = 16) : String
      String.build(size) do |io|
        size.times { io << SALT_CHARS[Random::Secure.rand(SALT_CHARS.size)] }
      end
    end

    # True when *text* looks like a crypt hash (`$id$...`, with the crypt(3) salt alphabet and an optional `rounds=N`), as nuageinit
    # decides for `chpasswd` list entries.
    def self.hash?(text : String) : Bool
      text.matches?(/\A\$[0-9]+\$(rounds=[0-9]+\$)?[.\/A-Za-z0-9_-]+\$/)
    end

    # The raw crypt(3) call with a full *setting* (`$6$salt`, ...).
    def self.crypt(password : String, setting : String) : String
      {% if flag?(:freebsd) %}
        raise Error.new("password contains a NUL byte") if password.includes?('\0')
        data = LibCrypt::CryptData.new
        begin
          result = LibCrypt.crypt_r(password, setting, pointerof(data))
          raise Error.new("crypt failed for setting #{setting.split('$')[0..1].join('$')}$...") if result.null?
          hash = String.new(result)
          # crypt(3) reports a bad setting with a string starting with '*'.
          raise Error.new("crypt rejected the setting") if hash.starts_with?('*')
          hash
        ensure
          # crypt(3) leaves intermediate state (derived from the password) in
          # its work buffer. The *password* String itself is immutable and
          # shared in Crystal and cannot be wiped.
          LibCrypt.explicit_bzero(pointerof(data).as(Void*), LibC::SizeT.new(sizeof(LibCrypt::CryptData)))
        end
      {% else %}
        raise Error.new("FreeBSD::Crypt requires FreeBSD")
      {% end %}
    end
  end
end
