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
#include <ifaddrs.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#ifdef HAVE_NETINET_ETHER_H
#include <netinet/ether.h>
#endif

#include "endoor.h"
#include "bridge.h"
#include "log.h"


void set_rnd_mac(char *hwaddr)
{
   int fd;

   if ((fd = open("/dev/random", O_RDONLY)) == -1)
   {
      log_msg(LOG_ERR, "open failed");
      return;
   }
   if (read(fd, hwaddr, 6) == -1)
   {
      log_msg(LOG_ERR, "read from /dev/random failed");
      //if read() fails clear address to not reveal stack contents
      memset(hwaddr, 0, 6);
   }
   close(fd);

   hwaddr[0] &= 0xfe;
   hwaddr[0] |= 2;
}


/*! Send arp requests to all hosts on interface defined by ii with IP addresses defined by dst/dmsk.
 */
int send_arp(if_info_t *ii, short vlan, const char *hwaddr, uint32_t src, uint32_t dst, uint32_t dmsk)
{
   int len = sizeof(struct ether_header) + sizeof(struct ether_arp);
   char buf[len + 4];
   struct ether_header *eh = (struct ether_header*) buf;
   struct ether_arp *ah;

   memcpy(eh->ether_src, hwaddr, 6);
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

   memcpy(ah->arp_sha, hwaddr, 6);
   *((uint32_t*) &ah->arp_spa) = htonl(src);
   memset(ah->arp_tha, 0, 6);

   // calculate network (lowest) address
   dst &= dmsk;
   int n = ~dmsk + 1;

   for (int i = 0; i < n; i++, dst++)
   {
      *((uint32_t*) &ah->arp_tpa) = htonl(dst);
      write_out(ii, buf, len);
   }

   return 0;
}


int if_arping(if_info_t *ii)
{
   struct ifaddrs *ifaddr;
   char hwaddr[6];

   if (getifaddrs(&ifaddr) == -1)
   {
      log_msg(LOG_ERR, "getifaddrs() failed:");
      return -1;
   }

   set_rnd_mac(hwaddr);

   for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next)
   {
      if (ifa->ifa_addr == NULL)
         continue;

      // ignore all addresses exept IP
      if (ifa->ifa_addr->sa_family != AF_INET)
         continue;

      // ignore addresses from other network interfaces
      if (strcmp(ifa->ifa_name, ii->ifname))
         continue;

      //send_arp(ii, 0, ntohl(((struct sockaddr_in*) ifa->ifa_addr)->sin_addr.s_addr), ntohl(((struct sockaddr_in*) ifa->ifa_addr)->sin_addr.s_addr), ntohl(((struct sockaddr_in*) ifa->ifa_netmask)->sin_addr.s_addr));
      send_arp(ii, 0, hwaddr, 0, ntohl(((struct sockaddr_in*) ifa->ifa_addr)->sin_addr.s_addr), ntohl(((struct sockaddr_in*) ifa->ifa_netmask)->sin_addr.s_addr));
  }

  freeifaddrs(ifaddr);
  return 0;
}
