/* Make two requests on the same uclient, and wait for a close between them. */
#include <stdbool.h>
#include <stdio.h>

#include <libubox/uloop.h>

#include "uclient.h"

#define TIMEOUT_MS	2000
#define DELAY_MS	300

static struct uclient *cl;
static int requests;

static void start_request(struct uloop_timeout *t)
{
	if (requests == 2) {
		uloop_end();
		return;
	}

	requests++;
	if (uclient_connect(cl) || uclient_http_set_request_type(cl, "GET") ||
	    uclient_request(cl)) {
		printf("request %d: not sent\n", requests);
		uloop_end();
	}
}

static struct uloop_timeout next_request = {
	.cb = start_request,
};

static void data_read_cb(struct uclient *cl)
{
	char buf[256];

	while (uclient_read(cl, buf, sizeof(buf)) > 0)
		;
}

static void data_eof_cb(struct uclient *cl)
{
	printf("request %d: %s\n", requests, cl->data_eof ? "complete" : "cut off");
	uloop_timeout_set(&next_request, DELAY_MS);
}

static void error_cb(struct uclient *cl, int code)
{
	printf("request %d: %s\n", requests, uclient_strerror(code));
	uloop_timeout_set(&next_request, DELAY_MS);
}

static const struct uclient_cb cb = {
	.data_read = data_read_cb,
	.data_eof = data_eof_cb,
	.error = error_cb,
};

int main(int argc, char **argv)
{
	if (argc != 2)
		return 1;

	uloop_init();
	cl = uclient_new(argv[1], NULL, &cb);
	if (!cl)
		return 1;

	uclient_set_timeout(cl, TIMEOUT_MS);
	start_request(NULL);
	uloop_run();
	uclient_free(cl);
	uloop_done();

	return 0;
}
