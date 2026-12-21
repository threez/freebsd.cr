/* Interop fixture: a plain libnv client of a Privsep service.
 *
 *   interop_client <socket path>
 *
 * Speaks the wire protocol with nvlist_send/nvlist_recv only: HELLO, then
 * calls "upcase", "write_to" (a descriptor argument) and "nope" (unknown op,
 * which makes the service trap this connection).
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/nv.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static nvlist_t *
call(int s, nvlist_t *req)
{
	nvlist_t *reply;

	if (nvlist_send(s, req) < 0)
		err(1, "nvlist_send");
	reply = nvlist_recv(s, 0);
	if (reply == NULL)
		return (NULL);
	return (reply);
}

int
main(int argc, char **argv)
{
	struct sockaddr_un sa;
	nvlist_t *hello, *shello, *req, *reply;
	int s, pfd[2];
	char buf[64];
	ssize_t n;

	if (argc != 2)
		errx(2, "usage: interop_client path");
	s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strlcpy(sa.sun_path, argv[1], sizeof(sa.sun_path));
	if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		err(1, "connect");

	hello = nvlist_create(0);
	nvlist_add_string(hello, "_kind", "hello");
	nvlist_add_string(hello, "_process", "cclient");
	nvlist_add_number(hello, "_api", 0);
	nvlist_add_number(hello, "_wire", 2);
	if (nvlist_send(s, hello) < 0)
		err(1, "hello send");
	nvlist_destroy(hello);

	shello = nvlist_recv(s, 0);
	if (shello == NULL)
		err(1, "hello recv");
	printf("server=%s kind=%s api=%ju\n", nvlist_get_string(shello, "_process"),
	    nvlist_get_string(shello, "_kind"), (uintmax_t)nvlist_get_number(shello, "_api"));
	nvlist_destroy(shello);

	/* upcase("hello") */
	req = nvlist_create(0);
	nvlist_add_string(req, "_kind", "call");
	nvlist_add_number(req, "_id", 1);
	nvlist_add_string(req, "_op", "upcase");
	nvlist_add_string(req, "s", "hello");
	reply = call(s, req);
	nvlist_destroy(req);
	if (reply == NULL)
		errx(1, "no reply to upcase");
	printf("upcase kind=%s id=%ju value=%s\n", nvlist_get_string(reply, "_kind"),
	    (uintmax_t)nvlist_get_number(reply, "_id"), nvlist_get_string(reply, "value"));
	nvlist_destroy(reply);

	/* write_to(sink = descriptor, text) */
	if (pipe(pfd) < 0)
		err(1, "pipe");
	req = nvlist_create(0);
	nvlist_add_string(req, "_kind", "call");
	nvlist_add_number(req, "_id", 2);
	nvlist_add_string(req, "_op", "write_to");
	nvlist_add_descriptor(req, "sink", pfd[1]);
	nvlist_add_string(req, "text", "via descriptor");
	reply = call(s, req);
	nvlist_destroy(req);
	if (reply == NULL)
		errx(1, "no reply to write_to");
	printf("write_to kind=%s\n", nvlist_get_string(reply, "_kind"));
	nvlist_destroy(reply);
	close(pfd[1]);
	n = read(pfd[0], buf, sizeof(buf) - 1);
	if (n < 0)
		err(1, "read");
	buf[n] = '\0';
	printf("piped=%s", buf);

	/* an error reply: the service raises for "boom" */
	req = nvlist_create(0);
	nvlist_add_string(req, "_kind", "call");
	nvlist_add_number(req, "_id", 3);
	nvlist_add_string(req, "_op", "boom");
	reply = call(s, req);
	nvlist_destroy(req);
	if (reply == NULL)
		errx(1, "no reply to boom");
	printf("boom kind=%s message=%s\n", nvlist_get_string(reply, "_kind"),
	    nvlist_get_string(reply, "message"));
	nvlist_destroy(reply);

	/* unknown op: the service traps and closes this connection */
	req = nvlist_create(0);
	nvlist_add_string(req, "_kind", "call");
	nvlist_add_number(req, "_id", 4);
	nvlist_add_string(req, "_op", "nope");
	reply = call(s, req);
	nvlist_destroy(req);
	printf("nope=%s\n", reply == NULL ? "closed" : "answered");
	return (0);
}
