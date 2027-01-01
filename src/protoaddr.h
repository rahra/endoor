/* Copyright 2022-2027 Bernhard R. Fischer.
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

/*! \file protoaddr.c
 * This file contains the code for managing the protocol address lists (mac
 * address table).
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2027/01/01
 */

#ifndef PROTOADDR_H
#define PROTOADDR_H

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <pthread.h>

#define HWADDR_COPY(x, y) memcpy(x, y, 6)
#define HWADDR_CMP(x, y) memcmp(x, y, 6)

#define MAX_AGE 120
// flags (bits >= 16 may be used for custom addresses)
//! address is router
#define PA_ROUTER 0x1000
//! address is client on inside interface
#define PA_CLIENT 0x2000
//! max length of proto address
#define PA_ADDR_LEN 256
//! default max entries in sub pa lists
#define PA_MAX_ADDR_ENTRY 32

/* All address families defined here should be greater than AF_MAX(46). */
#define AF_VLAN 47
#define AF_MDNS 5353
#define AF_NBNS 137

typedef struct proto_addr
{
   //! address family (0, AF_PACKET, AF_INET, AF_INET6)
   int family;
   //! address
   char addr[PA_ADDR_LEN];
   //! last time seen
   time_t age;
   //! number of hits
   unsigned hits;
   //! various flags, (PA_ROUTER)
   int flags;
   //! size of protocol address list
   int size;
   //! number of entries in protocal address list
   int cnt;
   //! protocol address list
   struct proto_addr *list;
   //! mutex
   pthread_mutex_t mutex;
} proto_addr_t;


int init_pa_list(proto_addr_t *, int );
proto_addr_t *update_table(proto_addr_t *, const char *, int , const char *, int );
void pa_cleanup(proto_addr_t *, int);
int search_router(proto_addr_t *, char *);
int search_client(proto_addr_t *, char *, char *);
proto_addr_t *update_entry(proto_addr_t *, int , const char *, int);
int addr_size(int);
int addr_cmp(const char *, const char *, int);

#endif

