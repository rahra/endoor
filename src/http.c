/* Copyright 2022-2026 Bernhard R. Fischer.
 *
 * This file is part of Endoor.
 *
 * Endoor is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3 of the License.
 *
 * Endoor is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Endoor. If not, see <http://www.gnu.org/licenses/>.
 */

/*! \file http.c
 * This file contains the HTTP protocol handling.
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2026/12/28
 */

#include <stdio.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <syslog.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "log.h"
#include "http.h"
#include "bridge.h"
#include "cli.h"
#include "json.h"
#include "endoor.h"
#include "estring.h"


//! Authorization bearer for HTTP requests
char *bearer_ = NULL;


int check_bearer(char *bearer)
{
   char *s, *r;

   if (bearer_ == NULL)
      return 200;

   s = strtok_r(bearer, " ", &r);
   if (s == NULL || strcasecmp(s, "bearer"))
      return 401;

   s = strtok_r(NULL, " ", &r);
   if (s == NULL || strcasecmp(s, bearer_))
      return 401;

   return 200;
}


const char *status(int n)
{
   switch (n)
   {
      case 200:
         return "HTTP/1.0 200 OK";

      case 400:
         return "HTTP/1.0 400 Bad Request";

      case 401:
         return "HTTP/1.0 401 Unauthorized";

      case 404:
         return "HTTP/1.0 404 Not Found";

      case 500:
         return "HTTP/1.0 500 Internal Server Error";

      default:
      case 501:
         return "HTTP/1.0 501 Not Implemented";
   }
}


int handle_request(int fd, if_info_t *ii)
{
   char buf[4096];
   char *argv[16];
   char *s, *r;
   int len, argc, code;
   char *url = "/api/v1/";
   json_t J;
   int method = 0;
   time_t ts = time(NULL);

   log_msg(LOG_DEBUG, "handling HTTP request on %d", fd);
   if ((len = read(fd, buf, sizeof(buf) - 1)) == -1)
   {
      log_msg(LOG_ERR, "read failed: %s", strerror(errno));
      return -1;
   }

   if (!len)
   {
      log_msg(LOG_DEBUG, "eof on %d", fd);
      return 0;
   }

   code = 500;
   if (jinit(&J) == -1)
     goto hr_exit;

   log_msg(LOG_DEBUG, "read %d bytes on %d", len, fd);
   buf[len] = '\0';
   s = strtok_r(buf, "\r\n", &r);
   argc = parse_cmd(s, argv, 4);

   code = 400;
   if (argc < 3 || (strcmp(argv[2], "HTTP/1.0") && strcmp(argv[2], "HTTP/1.1")))
      goto hr_exit;

   code = 501;
   if (!strcmp(argv[0], "GET"))
      method = METHOD_GET;
   else if (!strcmp(argv[0], "HEAD"))
      method = METHOD_HEAD;
   else
      goto hr_exit;
   char *uri = argv[1];

   // parse HTTP headers
   code = 401;
   for (s = strtok_r(NULL, "\r\n", &r); s != NULL; s = strtok_r(NULL, "\r\n", &r))
   {
      argc = parse_cmd0(s, argv, 16, ":");
      if (argc < 2)
         continue;
      if (!strcasecmp("authorization", argv[0]))
         code = check_bearer(argv[1]);
   }

   if (bearer_ != NULL && code != 200)
      goto hr_exit;

   code = 404;
   if (strlen(uri) <= strlen(url) || strncmp(uri, url, strlen(url)))
      goto hr_exit;

   if ((argc = parse_cmd0(uri + strlen(url), argv, 16, "?&")) < 1)
      goto hr_exit;

   if (!strcmp(argv[0], "dump"))
   {
      code = 200;
      jochar(&J, '{');
      jint(&J, "curtime", ts, 1);
      jpalist(&J, &ii->mtbl, 1);
      junsep(&J);
      jcchar(&J, '}');
      junsep(&J);
   }

hr_exit:
   log_msg(LOG_INFO, "sending HTTP response %d", code);

   if (code == 200)
   {
      struct tm gmt;
      static const char *DAYS[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
      static const char *MONTHS[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
      gmtime_r(&ts, &gmt);

      len = snprintf(buf, sizeof(buf), "%s\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpires: %s, %02d %s %04d %02d:%02d:%02d GMT\r\n\r\n",
            status(code), J.len,
            DAYS[gmt.tm_wday], gmt.tm_mday, MONTHS[gmt.tm_mon], gmt.tm_year + 1900, gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
   }
   else
   {
      const char *authhdr = code == 401 ? "WWW-Authenticate: Bearer\r\n" : "";
      len = snprintf(buf, sizeof(buf), "%s\r\n%sContent-Type: application/json\r\n\r\n{\"message\": \"%s\"}", status(code), authhdr, status(code));
      J.len = 0;
   }

   // safety check
   if (len >= (int) sizeof(buf))
      len = sizeof(buf);

   // send HTTP header
   if (write(fd, buf, len) == -1)
      log_msg(LOG_ERR, "failed to write to HTTP client on %d: %s", fd, strerror(errno));

   // send HTTP body
   if (method == METHOD_GET)
      if (write(fd, J.buf, J.len) == -1)
         log_msg(LOG_ERR, "failed to write to HTTP client on %d: %s", fd, strerror(errno));

   return 0;
}


void *handle_http(void *p)
{
   http_param_t *hp = (http_param_t*) p;
   struct sockaddr_in saddr;
   socklen_t addrlen;
   int fd;

   for (;;)
   {
      log_msg(LOG_DEBUG, "waiting for connections on %d", hp->fd);
      addrlen = sizeof(saddr);
      if ((fd = accept(hp->fd, (struct sockaddr*) &saddr, &addrlen)) == -1)
      {
         log_msg(LOG_ERR, "accept failed: %s", strerror(errno));
         continue;
      }
      handle_request(fd, hp->ii);
      close(fd);
   }
}

