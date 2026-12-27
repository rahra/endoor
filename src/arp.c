/* Copyright 2026 Bernhard R. Fischer.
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

/*! \file arp.c
 * This file contains the code for sending arp requests.
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2026/12/27
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <string.h>
#ifdef HAVE_NETINET_ETHER_H
#include <netinet/ether.h>
#endif

#include "endoor.h"
#include "bridge.h"


int send_arp(if_info_t *ii, short vlan, uint32_t src, uint32_t dst, int dstplen)
{
   int len = sizeof(struct ether_header) + sizeof(struct ether_arp);
   char buf[len + 4];
   struct ether_header *eh = (struct ether_header*) buf;
   struct ether_arp *ah;

   memcpy(eh->ether_src, ii->hwaddr, 6);
   memset(eh->ether_dst, -1, 6);
   if (vlan)
   {
      eh->ether_type = htons(ETHERTYPE_VLAN);
      short *vh = (short*) (eh + 1);
      *vh++ = htons(vlan);
      *vh++ = htons(ETHERTYPE_ARP);
      ah = (struct ether_arp*) vh;
      len += 4;
   }
   else
   {
      eh->ether_type = htons(ETHERTYPE_ARP);
      ah = (struct ether_arp*) (eh + 1);
   }

   ah->arp_hrd = htons(ARPHRD_ETHER);
   ah->arp_pro = htons(ETHERTYPE_IP);
   ah->arp_hln = 6;
   ah->arp_pln = 4;
   ah->arp_op = htons(ARPOP_REQUEST);

   memcpy(ah->arp_sha, ii->hwaddr, 6);
   memcpy(ah->arp_spa, &src, 4);
   memset(ah->arp_tha, 0, 6);

   // calculate network (lowest) address
   dst &= ~((1L << (32 - dstplen)) - 1);
   int n = 1 << (32 - dstplen);

   for (int i = 0; i < n; i++, dst++)
   {
      *((uint32_t*) &ah->arp_tpa) = htonl(dst);
      write_out(ii, buf, len);
   }

   return 0;
}

