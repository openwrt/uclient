/*
 * uclient - ustream based protocol client library
 *
 * Copyright (C) 2014 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <ctype.h>
#include <getopt.h>
#include <fcntl.h>
#include <glob.h>
#include <stdint.h>
#include <inttypes.h>
#include <signal.h>
#include <errno.h>

#include <libubox/blobmsg.h>
#include <libubox/list.h>

#include "progress.h"
#include "uclient.h"
#include "uclient-utils.h"

#ifndef strdupa
#define strdupa(x) strcpy(alloca(strlen(x)+1),x)
#endif

struct header {
	struct list_head list;
	char *name;
	char *value;
};

static const char *user_agent = "uclient-fetch";
static const char *method = NULL;
static const char *post_data;
static const char *post_file;
static char opt_post = 0; /* 1 when --post-data/file is used, 2 when --body-data/file is used */
static struct ustream_ssl_ctx *ssl_ctx;
static const struct ustream_ssl_ops *ssl_ops;
static int quiet = false;
static bool verify = true;
static bool proxy = true;
static bool default_certs = false;
static bool no_output;
static const char *opt_output_file;
static int output_fd = -1;
static int error_ret;
static off_t out_offset;
static off_t out_bytes;
static off_t out_len;
static char *auth_str;
static char **urls;
static int n_urls;
static int timeout;
static int redirects;
static bool resume, cur_resume;
static LIST_HEAD(headers);

static struct progress pmt;
static struct uloop_timeout pmt_timer;

static int init_request(struct uclient *cl, bool retry);
static void request_done(struct uclient *cl);
static int set_request_url(struct uclient **cl, const char *url);

static void pmt_update(struct uloop_timeout *t)
{
	progress_update(&pmt, out_offset, out_bytes, out_len);
	uloop_timeout_set(t, 1000);
}

static const char *getenv_nonempty(const char *name)
{
	const char *value = getenv(name);

	return value && *value ? value : NULL;
}

static size_t parse_ip(const char *value, size_t len, struct in6_addr *addr)
{
	char buf[INET6_ADDRSTRLEN];

	if (len >= 2 && value[0] == '[' && value[len - 1] == ']') {
		value++;
		len -= 2;
	}
	if (len >= sizeof(buf))
		return 0;

	memcpy(buf, value, len);
	buf[len] = '\0';
	if (inet_pton(AF_INET, buf, addr) == 1)
		return sizeof(struct in_addr);
	if (inet_pton(AF_INET6, buf, addr) == 1)
		return sizeof(struct in6_addr);
	return 0;
}

static bool proxy_bypassed(const char *host)
{
	static const char whitespace[] = " \t\r\n\v\f";
	const char *list, *entry, *end;
	struct in6_addr host_addr;
	size_t host_len, host_ip_len;

	list = getenv_nonempty("no_proxy");
	if (!list)
		list = getenv_nonempty("NO_PROXY");
	if (!list)
		return false;

	list += strspn(list, whitespace);
	if (*list == '*' && !list[1 + strspn(list + 1, whitespace)])
		return true;

	host_len = strlen(host);
	host_ip_len = parse_ip(host, host_len, &host_addr);
	while (*list) {
		struct in6_addr entry_addr;
		size_t len, ip_len;

		entry = list;
		list += strcspn(list, ",");
		end = list;
		if (*list)
			list++;
		while (entry < end && isspace((unsigned char)*entry))
			entry++;
		while (end > entry && isspace((unsigned char)end[-1]))
			end--;
		len = end - entry;
		if (!len)
			continue;

		ip_len = parse_ip(entry, len, &entry_addr);
		if (host_ip_len || ip_len) {
			if (host_ip_len == ip_len && !memcmp(&host_addr, &entry_addr, ip_len))
				return true;
			continue;
		}

		if (*entry == '.') {
			entry++;
			len--;
		}
		if (len && len <= host_len &&
		    (len == host_len || host[host_len - len - 1] == '.') &&
		    !strncasecmp(host + host_len - len, entry, len))
			return true;
	}

	return false;
}

static const char *
get_proxy_url(const char *scheme_prefix, const char *host)
{
	const char *url;

	if (!proxy)
		return NULL;

	if (!strcmp(scheme_prefix, "https://")) {
		url = getenv_nonempty("https_proxy");
		if (!url)
			url = getenv_nonempty("HTTPS_PROXY");
	} else {
		url = getenv_nonempty("http_proxy");
		/* CGI can populate HTTP_PROXY from a request header. */
		if (!url && !getenv("REQUEST_METHOD"))
			url = getenv_nonempty("HTTP_PROXY");
	}

	return url && !proxy_bypassed(host) ? url : NULL;
}

static int open_output_file(const char *path, uint64_t resume_offset)
{
	const char *output_file = opt_output_file;
	char *filename = NULL;
	int flags;
	int ret;

	/*
	 * When all URLs are written to a single -O file, keep appending to the
	 * descriptor opened for the first URL instead of truncating it again
	 * for every subsequent URL.
	 */
	if (output_file && strcmp(output_file, "-") && output_fd >= 0)
		return output_fd;

	if (cur_resume)
		flags = O_RDWR;
	else
		flags = O_WRONLY | O_TRUNC;

	if (!cur_resume && !output_file)
		flags |= O_EXCL;

	flags |= O_CREAT;

	if (output_file) {
		if (!strcmp(output_file, "-")) {
			if (!quiet)
				fprintf(stderr, "Writing to stdout\n");

			ret = STDOUT_FILENO;
			goto done;
		}
	} else {
		filename = uclient_get_url_filename(path, "index.html");
		if (!filename) {
			ret = -ENOMEM;
			goto out;
		}

		output_file = filename;
	}

	if (!quiet)
		fprintf(stderr, "Writing to '%s'\n", output_file);
	ret = open(output_file, flags, 0644);
	if (ret < 0)
		goto free;

	if (resume_offset &&
	    lseek(ret, resume_offset, SEEK_SET) < 0) {
		if (!quiet)
			fprintf(stderr, "Failed to seek %"PRIu64" bytes in output file\n", resume_offset);
		close(ret);
		ret = -1;
		goto free;
	}

	out_offset = resume_offset;
	out_bytes += resume_offset;
done:
	if (!quiet) {
		progress_init(&pmt, output_file);
		pmt_timer.cb = pmt_update;
		pmt_timer.cb(&pmt_timer);
	}

free:
	free(filename);
out:
	return ret;
}

static void header_done_cb(struct uclient *cl)
{
	enum {
		H_RANGE,
		H_LEN,
		__H_MAX
	};
	static const struct blobmsg_policy policy[__H_MAX] = {
		[H_RANGE] = { .name = "content-range", .type = BLOBMSG_TYPE_STRING },
		[H_LEN] = { .name = "content-length", .type = BLOBMSG_TYPE_STRING },
	};
	struct blob_attr *tb[__H_MAX];
	uint64_t resume_offset = 0, resume_end, resume_size;

	if (redirects < 10) {
		int ret = uclient_http_redirect_with_proxy(cl, get_proxy_url);

		if (ret < 0) {
			const struct uclient_url *url = cl->proxy_url ? cl->proxy_url : cl->url;

			if (!quiet)
				fprintf(stderr, "Failed to follow redirect for %s on %s\n",
					url->location, url->host);
			error_ret = 8;
			request_done(cl);
			return;
		}
		if (ret > 0) {
			const struct uclient_url *url = cl->proxy_url ? cl->proxy_url : cl->url;

			if (!quiet)
				fprintf(stderr, "Redirected to %s on %s\n",
					url->location, url->host);

			redirects++;
			return;
		}
	}

	if (cl->status_code == 204 && cur_resume) {
		/* Resume attempt failed, try normal download */
		cur_resume = false;
		if (init_request(cl, true)) {
			error_ret = 4;
			request_done(cl);
		}
		return;
	}

	blobmsg_parse(policy, __H_MAX, tb, blob_data(cl->meta), blob_len(cl->meta));

	switch (cl->status_code) {
	case 416:
		if (!quiet)
			fprintf(stderr, "File download already fully retrieved; nothing to do.\n");
		request_done(cl);
		break;
	case 206:
		if (!cur_resume) {
			if (!quiet)
				fprintf(stderr, "Error: Partial content received, full content requested\n");
			error_ret = 8;
			request_done(cl);
			break;
		}

		if (!tb[H_RANGE]) {
			if (!quiet)
				fprintf(stderr, "Content-Range header is missing\n");
			error_ret = 8;
			request_done(cl);
			break;
		}

		if (sscanf(blobmsg_get_string(tb[H_RANGE]),
			   "bytes %"PRIu64"-%"PRIu64"/%"PRIu64,
			   &resume_offset, &resume_end, &resume_size) != 3) {
			if (!quiet)
				fprintf(stderr, "Content-Range header is invalid\n");
			error_ret = 8;
			request_done(cl);
			break;
		}
		/* fall through */
	case 204:
	case 200:
		if (no_output)
			break;

		if (tb[H_LEN])
			out_len = strtoull(blobmsg_get_string(tb[H_LEN]), NULL, 10);

		output_fd = open_output_file(cl->url->location, resume_offset);
		if (output_fd < 0) {
			if (!quiet)
				perror("Cannot open output file");
			error_ret = 3;
			request_done(cl);
		}
		break;

	default:
		if (!quiet)
			fprintf(stderr, "HTTP error %d\n", cl->status_code);
		request_done(cl);
		error_ret = 8;
		break;
	}
}

static void read_data_cb(struct uclient *cl)
{
	char buf[256];
	ssize_t n;
	int len, offset;

	if (!no_output && output_fd < 0)
		return;

	while (1) {
		len = uclient_read(cl, buf, sizeof(buf));
		if (len <= 0)
			return;

		out_bytes += len;
		if (no_output)
			continue;

		offset = 0;
		while (offset < len) {
			n = write(output_fd, buf + offset, len - offset);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				if (!quiet)
					perror("Write to output file failed");
				error_ret = 2;
				request_done(cl);
				return;
			}
			offset += n;
		}
	}
}

static void msg_connecting(struct uclient *cl)
{
	char addr[INET6_ADDRSTRLEN];
	int port;

	if (quiet)
		return;

	uclient_get_addr(addr, &port, &cl->remote_addr);
	fprintf(stderr, "Connecting to %s:%d\n", addr, port);
}

static void check_resume_offset(struct uclient *cl)
{
	struct stat st;
	char *file;
	int ret;

	file = uclient_get_url_filename(cl->url->location, "index.html");
	if (!file)
		return;

	ret = stat(file, &st);
	free(file);
	if (ret)
		return;

	if (!st.st_size)
		return;

	uclient_http_set_range_offset(cl, st.st_size);
}

static int init_request_headers(struct uclient *cl)
{
	struct header *h;
	const char *content_type = "application/x-www-form-urlencoded";
	int rc;

	rc = uclient_http_set_request_type(cl, method);
	if (rc)
		return rc;

	uclient_http_reset_headers(cl);

	list_for_each_entry(h, &headers, list) {
		if (!strcasecmp(h->name, "Content-Type")) {
			if (!opt_post)
				return -EINVAL;

			content_type = h->value;
		} else if (!strcasecmp(h->name, "User-Agent")) {
			user_agent = h->value;
		} else {
			uclient_http_set_header(cl, h->name, h->value);
		}
	}

	uclient_http_set_header(cl, "User-Agent", user_agent);

	if (cur_resume)
		check_resume_offset(cl);

	if (opt_post)
		uclient_http_set_header(cl, "Content-Type", content_type);

	return 0;
}

static int init_request(struct uclient *cl, bool retry)
{
	int rc;

	out_offset = 0;
	out_bytes = 0;
	out_len = 0;
	if (!retry) {
		redirects = 0;
		uclient_http_set_ssl_ctx(cl, ssl_ops, ssl_ctx, verify);
	}

	if (timeout)
		cl->timeout_msecs = timeout * 1000;

	rc = uclient_connect(cl);
	if (rc)
		return rc;

	msg_connecting(cl);

	if (retry) {
		/* Keep the method and headers of the request that reached this URL. */
		rc = uclient_http_set_range_offset(cl, 0);
		if (rc)
			return rc;
		if (redirects)
			return uclient_request(cl);
	} else {
		rc = init_request_headers(cl);
		if (rc)
			return rc;
	}

	if (post_data) {
		uclient_write(cl, post_data, strlen(post_data));
	}
	else if(post_file)
	{
		FILE *input_file;

		input_file = fopen(post_file, "r");
		if (!input_file)
			return errno;

		char tbuf[1024];
		size_t rlen = 0;
		do
		{
			rlen = fread(tbuf, 1, sizeof(tbuf), input_file);
			uclient_write(cl, tbuf, rlen);
		}
		while(rlen);

		fclose(input_file);
	}

	rc = uclient_request(cl);
	if (rc)
		return rc;

	return 0;
}

static void request_done(struct uclient *cl)
{
	if (n_urls) {
		/*
		 * Close the finished per-URL file before starting the next URL.
		 * A single -O file (and stdout) is kept open so the URLs are
		 * concatenated into it.
		 */
		if (output_fd >= 0 && output_fd != STDOUT_FILENO && !opt_output_file) {
			close(output_fd);
			output_fd = -1;
		}
		error_ret = set_request_url(&cl, *urls);
		n_urls--;
		urls++;
		cur_resume = resume;
		if (!error_ret)
			error_ret = init_request(cl, false);
		if (error_ret == 0)
			return;
	}

	if (output_fd >= 0 && !opt_output_file) {
		close(output_fd);
		output_fd = -1;
	}
	uclient_disconnect(cl);
	uloop_end();
}


static void eof_cb(struct uclient *cl)
{
	/*
	 * The progress meter is only set up in open_output_file(), which is
	 * skipped when there is no output (e.g. --spider). Don't touch pmt in
	 * that case, it is still zero-initialized (NULL curfile, unset timer).
	 */
	if (!quiet && !no_output) {
		pmt_update(&pmt_timer);
		uloop_timeout_cancel(&pmt_timer);
		fprintf(stderr, "\n");
	}

	if (!cl->data_eof) {
		if (!quiet)
			fprintf(stderr, "Connection reset prematurely\n");
		error_ret = 4;
	} else if (!quiet) {
		fprintf(stderr, "Download completed (%"PRIu64" bytes)\n", (uint64_t) out_bytes);
	}
	request_done(cl);
}

static void
handle_uclient_log_msg(struct uclient *cl, enum uclient_log_type type, const char *msg)
{
	static const char * const type_str_list[] = {
		[UCLIENT_LOG_SSL_ERROR] = "SSL error",
		[UCLIENT_LOG_SSL_VERIFY_ERROR] = "SSL verify error",
	};
	const char *type_str = NULL;

	if (type < ARRAY_SIZE(type_str_list))
		type_str = type_str_list[type];
	if (!type_str)
		type_str = "Unknown";

	fprintf(stderr, "%s: %s\n", type_str, msg);
}

static void handle_uclient_error(struct uclient *cl, int code)
{
	const char *type = "Unknown error";
	bool ignore = false;

	switch(code) {
	case UCLIENT_ERROR_CONNECT:
		type = "Connection failed";
		error_ret = 4;
		break;
	case UCLIENT_ERROR_TIMEDOUT:
		type = "Connection timed out";
		error_ret = 4;
		break;
	case UCLIENT_ERROR_PROXY:
		if (!quiet)
			fprintf(stderr, "Proxy CONNECT failed: HTTP %d\n", cl->status_code);
		error_ret = 8;
		request_done(cl);
		return;
	case UCLIENT_ERROR_SSL_INVALID_CERT:
		type = "Invalid SSL certificate";
		ignore = !verify;
		error_ret = 5;
		break;
	case UCLIENT_ERROR_SSL_CN_MISMATCH:
		type = "Server hostname does not match SSL certificate";
		ignore = !verify;
		error_ret = 5;
		break;
	default:
		error_ret = 1;
		break;
	}

	if (!quiet)
		fprintf(stderr, "Connection error: %s%s\n", type, ignore ? " (ignored)" : "");

	if (ignore)
		error_ret = 0;
	else
		request_done(cl);
}

static const struct uclient_cb cb = {
	.header_done = header_done_cb,
	.data_read = read_data_cb,
	.data_eof = eof_cb,
	.error = handle_uclient_error,
	.log_msg = handle_uclient_log_msg,
};

static int set_request_url(struct uclient **cl, const char *url)
{
	const char *path = url + strcspn(url, "/?#");
	const char *target = url;
	char *absolute = NULL;
	int ret = 1;

	if (path == url || path[-1] != ':' || *path != '/') {
		if (asprintf(&absolute, "http://%s", url) < 0) {
			fprintf(stderr, "Failed to set URL '%s'\n", url);
			return 1;
		}
		target = absolute;
	}

	if (!*cl)
		*cl = uclient_new(target, auth_str, &cb);

	if (!*cl)
		fprintf(stderr, "Failed to allocate uclient context\n");
	else if (uclient_set_url_with_proxy(*cl, target, auth_str, get_proxy_url))
		fprintf(stderr, "Failed to set URL '%s'\n", url);
	else
		ret = 0;

	free(absolute);
	return ret;
}

static void usage(const char *progname)
{
	fprintf(stderr,
		"Usage: %s [options] <URL>\n"
		"Options:\n"
		"	-4				Use IPv4 only\n"
		"	-6				Use IPv6 only\n"
		"	-O <file>			Redirect output to file (use \"-\" for stdout)\n"
		"	-P <dir>			Set directory for output files\n"
		"	--quiet | -q			Turn off status messages\n"
		"	--continue | -c			Continue a partially-downloaded file\n"
		"	--header='Header: value'	Add HTTP header. Multiple allowed\n"
		"	--user=<user>			HTTP authentication username\n"
		"	--password=<password>		HTTP authentication password\n"
		"	--user-agent | -U <str>		Set HTTP user agent\n"
		"	--post-data=STRING		use the POST method; send STRING as the data\n"
		"	--post-file=FILE		use the POST method; send FILE as the data\n"
		"	--method=METHOD		use the HTTP method e.g. PUT\n"
		"	--body-data=STRING		with --method send the STRING in body\n"
		"	--body-file=FILE		with --method send the FILE content in body\n"
		"	--spider | -s			Spider mode - only check file existence\n"
		"	--timeout=N | -T N		Set connect/request timeout to N seconds\n"
		"	--proxy=on | -Y on		Enable interpretation of proxy env vars (default)\n"
		"	--proxy=off | -Y off |\n"
		"	--no-proxy           		Disable interpretation of proxy env vars\n"
		"\n"
		"HTTPS options:\n"
		"	--ca-certificate=<cert>		Load CA certificates from file <cert>\n"
		"	--no-check-certificate		don't validate the server's certificate\n"
		"	--ciphers=<cipherlist>		Set the cipher list string\n"
		"\n", progname);
	error_ret = 1;
}

static void init_ca_cert(void)
{
	glob_t gl;
	unsigned int i;

	glob("/etc/ssl/certs/*.crt", 0, NULL, &gl);
	for (i = 0; i < gl.gl_pathc; i++)
		ssl_ops->context_add_ca_crt_file(ssl_ctx, gl.gl_pathv[i]);
	globfree(&gl);
}

static void no_ssl(const char *progname)
{
	fprintf(stderr,
	        "%s: SSL support not available, please install one of the "
	        "libustream-.*[ssl|tls] packages as well as the ca-bundle and "
		"ca-certificates packages.\n",
	        progname);
	error_ret = 1;
}

static void debug_cb(void *priv, int level, const char *msg)
{
	fprintf(stderr, "%s\n", msg);
}

static bool is_valid_header(char *str)
{
	char *tmp = str;

	/* First character must be a letter */
	if (!isalpha((unsigned char)*tmp))
		return false;

	/* Subsequent characters must be letters, numbers or dashes */
	while (*(++tmp) != '\0') {
		if (!isalnum((unsigned char)*tmp) && *tmp != '-')
			return false;
	}

	return true;
};

enum {
	L_NO_CHECK_CERTIFICATE,
	L_CA_CERTIFICATE,
	L_CIPHERS,
	L_USER,
	L_PASSWORD,
	L_USER_AGENT,
	L_POST_DATA,
	L_POST_FILE,
	L_METHOD,
	L_BODY_DATA,
	L_BODY_FILE,
	L_SPIDER,
	L_TIMEOUT,
	L_CONTINUE,
	L_PROXY,
	L_NO_PROXY,
	L_QUIET,
	L_VERBOSE,
	L_HEADER,
};

static const struct option longopts[] = {
	[L_NO_CHECK_CERTIFICATE] = { "no-check-certificate", no_argument, NULL, 0 },
	[L_CA_CERTIFICATE] = { "ca-certificate", required_argument, NULL, 0 },
	[L_CIPHERS] = { "ciphers", required_argument, NULL, 0 },
	[L_USER] = { "user", required_argument, NULL, 0 },
	[L_PASSWORD] = { "password", required_argument, NULL, 0 },
	[L_USER_AGENT] = { "user-agent", required_argument, NULL, 0 },
	[L_POST_DATA] = { "post-data", required_argument, NULL, 0 },
	[L_POST_FILE] = { "post-file", required_argument, NULL, 0 },
	[L_METHOD] = { "method", required_argument, NULL, 0 },
	[L_BODY_DATA] = { "body-data", required_argument, NULL, 0 },
	[L_BODY_FILE] = { "body-file", required_argument, NULL, 0 },
	[L_SPIDER] = { "spider", no_argument, NULL, 0 },
	[L_TIMEOUT] = { "timeout", required_argument, NULL, 0 },
	[L_CONTINUE] = { "continue", no_argument, NULL, 0 },
	[L_PROXY] = { "proxy", required_argument, NULL, 0 },
	[L_NO_PROXY] = { "no-proxy", no_argument, NULL, 0 },
	[L_QUIET] = { "quiet", no_argument, NULL, 0 },
	[L_VERBOSE] = { "verbose", no_argument, NULL, 0 },
	[L_HEADER] = { "header", required_argument, NULL, 0 },
	{}
};



int main(int argc, char **argv)
{
	const char *progname = argv[0];
	char *username = NULL;
	char *password = NULL;
	struct uclient *cl = NULL;
	int longopt_idx = 0;
	bool has_cert = false;
	struct header *h, *th;
	char *tmp;
	int ch;
	int rc;
	int af = -1;
	int debug_level = 0;

	signal(SIGPIPE, SIG_IGN);
	ssl_ctx = uclient_new_ssl_context(&ssl_ops);

	while ((ch = getopt_long(argc, argv, "46cO:P:qsT:U:vY:", longopts, &longopt_idx)) != -1) {
		switch(ch) {
		case 0:
			switch (longopt_idx) {
			case L_NO_CHECK_CERTIFICATE:
				verify = false;
				if (ssl_ctx)
					ssl_ops->context_set_require_validation(ssl_ctx, verify);
				break;
			case L_CA_CERTIFICATE:
				has_cert = true;
				if (ssl_ctx)
					ssl_ops->context_add_ca_crt_file(ssl_ctx, optarg);
				break;
			case L_CIPHERS:
				if (ssl_ctx) {
					if (ssl_ops->context_set_ciphers(ssl_ctx, optarg)) {
						if (!quiet)
							fprintf(stderr, "No recognized ciphers in cipher list\n");
						exit(1);
					}
				}
				break;
			case L_USER:
				if (!strlen(optarg))
					break;
				username = strdupa(optarg);
				memset(optarg, '*', strlen(optarg));
				break;
			case L_PASSWORD:
				if (!strlen(optarg))
					break;
				password = strdupa(optarg);
				memset(optarg, '*', strlen(optarg));
				break;
			case L_USER_AGENT:
				user_agent = optarg;
				break;
			case L_POST_DATA:
				if (opt_post) {
					usage(progname);
					goto out;
				}
				opt_post = 1;
				post_data = optarg;
				break;
			case L_POST_FILE:
				if (opt_post) {
					usage(progname);
					goto out;
				}
				opt_post = 1;
				post_file = optarg;
				break;
			case L_METHOD:
				method = optarg;
				break;
			case L_BODY_DATA:
				if (opt_post) {
					usage(progname);
					goto out;
				}
				opt_post = 2;
				post_data = optarg;
				break;
			case L_BODY_FILE:
				if (opt_post) {
					usage(progname);
					goto out;
				}
				opt_post = 2;
				post_file = optarg;
				break;
			case L_SPIDER:
				no_output = true;
				break;
			case L_TIMEOUT:
				timeout = atoi(optarg);
				break;
			case L_CONTINUE:
				resume = true;
				break;
			case L_PROXY:
				if (strcmp(optarg, "on") != 0)
					proxy = false;
				break;
			case L_NO_PROXY:
				proxy = false;
				break;
			case L_QUIET:
				quiet = true;
				break;
			case L_VERBOSE:
				debug_level++;
				break;
			case L_HEADER:
				tmp = strchr(optarg, ':');
				if (!tmp) {
					usage(progname);
					goto out;
				}
				*(tmp++) = '\0';
				while (isspace((unsigned char)*tmp))
					++tmp;

				if (*tmp == '\0' || !is_valid_header(optarg) ||
				    strchr(tmp, '\n') || strchr(tmp, '\r')) {
					usage(progname);
					goto out;
				}
				h = malloc(sizeof(*h));
				if (!h) {
					perror("Set HTTP header");
					error_ret = 1;
					goto out;
				}
				h->name = optarg;
				h->value = tmp;
				list_add_tail(&h->list, &headers);
				break;
			default:
				usage(progname);
				goto out;
			}
			break;
		case '4':
			af = AF_INET;
			break;
		case '6':
			af = AF_INET6;
			break;
		case 'c':
			resume = true;
			break;
		case 'U':
			user_agent = optarg;
			break;
		case 'O':
			opt_output_file = optarg;
			break;
		case 'P':
			if (chdir(optarg)) {
				if (!quiet)
					perror("Change output directory");
				error_ret = 1;
				goto out;
			}
			break;
		case 'q':
			quiet = true;
			break;
		case 's':
			no_output = true;
			break;
		case 'T':
			timeout = atoi(optarg);
			break;
		case 'v':
			debug_level++;
			break;
		case 'Y':
			if (strcmp(optarg, "on") != 0)
				proxy = false;
			break;
		default:
			usage(progname);
			goto out;
		}
	}

	if (method) {
		if (opt_post == 1 || no_output) {
			/* --post-data/file or --spider can't be used with --method */
			usage(progname);
			goto out;
		}
	} else {
		if (opt_post == 1) {
			method = "POST";
		} else if (opt_post == 2) {
			/* --body-data/file specified but no --method */
			usage(progname);
			goto out;
		} else if (no_output) {
			/* Note: GNU wget --spider sends a HEAD and if it failed repeats with a GET */
			method = "HEAD";
		} else {
			method = "GET";
		}
	}

	argv += optind;
	argc -= optind;

	if (debug_level && ssl_ctx)
		ssl_ops->context_set_debug(ssl_ctx, debug_level, debug_cb, NULL);

	if (verify && !has_cert)
		default_certs = true;

	if (argc < 1) {
		usage(progname);
		goto out;
	}

	urls = argv + 1;
	n_urls = argc - 1;

	uloop_init();

	if (username) {
		rc = asprintf(&auth_str, "%s:%s", username, password ? password : "");
		if (rc < 0) {
			error_ret = 1;
			goto out;
		}
	}

	if (!quiet)
		fprintf(stderr, "Downloading '%s'\n", argv[0]);

	error_ret = set_request_url(&cl, argv[0]);
	if (error_ret)
		goto out;

	if (af >= 0)
		uclient_http_set_address_family(cl, af);

	if (ssl_ctx && default_certs)
		init_ca_cert();

	cur_resume = resume;
	rc = init_request(cl, false);
	if (!rc) {
		/* no error received, we can enter main loop */
		uloop_run();
	} else if (rc == UCLIENT_ERROR_MISSING_SSL_CONTEXT && !ssl_ctx) {
		no_ssl(progname);
	} else {
		fprintf(stderr, "Failed to send request: %s\n", strerror(rc));
		error_ret = 4;
		goto out;
	}

	uloop_done();

out:
	if (cl)
		uclient_free(cl);

	if (output_fd >= 0 && output_fd != STDOUT_FILENO)
		close(output_fd);

	if (ssl_ctx)
		ssl_ops->context_free(ssl_ctx);

	list_for_each_entry_safe(h, th, &headers, list) {
		list_del(&h->list);
		free(h);
	}

	free(auth_str);

	return error_ret;
}
