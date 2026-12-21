/* Interop fixture: a plain libnv server a Privsep client can call.
 *
 *   interop_server <socket path> <api id>
 *
 * Serves "upcase" and "pipe_text" (returns a descriptor) over libnv messages.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/nv.h>
#include <ctype.h>
#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct sockaddr_un sa;
	nvlist_t *hello, *chello, *req, *reply;
	int l, s, pfd[2];
	uint64_t api;
	const char *op;
	char *p, text[256];

	if (argc != 3)
		errx(2, "usage: interop_server path api");
	api = strtoull(argv[2], NULL, 10);
	l = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strlcpy(sa.sun_path, argv[1], sizeof(sa.sun_path));
	unlink(argv[1]);
	if (bind(l, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		err(1, "bind");
	if (listen(l, 1) < 0)
		err(1, "listen");
	s = accept(l, NULL, NULL);
	if (s < 0)
		err(1, "accept");

	chello = nvlist_recv(s, 0);
	if (chello == NULL)
		err(1, "client hello");
	nvlist_destroy(chello);
	hello = nvlist_create(0);
	nvlist_add_string(hello, "_kind", "hello");
	nvlist_add_string(hello, "_process", "cserver");
	nvlist_add_number(hello, "_api", api);
	nvlist_add_number(hello, "_wire", 2);
	if (nvlist_send(s, hello) < 0)
		err(1, "hello send");
	nvlist_destroy(hello);

	for (;;) {
		req = nvlist_recv(s, 0);
		if (req == NULL)
			break;
		op = nvlist_get_string(req, "_op");
		reply = nvlist_create(0);
		nvlist_add_string(reply, "_kind", "reply");
		nvlist_add_number(reply, "_id", nvlist_get_number(req, "_id"));
		if (strcmp(op, "upcase") == 0) {
			strlcpy(text, nvlist_get_string(req, "s"), sizeof(text));
			for (p = text; *p != '\0'; p++)
				*p = toupper((unsigned char)*p);
			nvlist_add_string(reply, "value", text);
		} else if (strcmp(op, "pipe_text") == 0) {
			if (pipe(pfd) < 0)
				err(1, "pipe");
			if (write(pfd[1], "from C", 6) != 6)
				err(1, "write");
			close(pfd[1]);
			nvlist_add_descriptor(reply, "value", pfd[0]);
		}
		if (nvlist_send(s, reply) < 0)
			err(1, "reply send");
		if (strcmp(op, "pipe_text") == 0)
			close(pfd[0]);
		nvlist_destroy(reply);
		nvlist_destroy(req);
	}
	return (0);
}
