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

/*! \file bridge.c
 * This file contains everything of the switching code, so switching frames
 * between the 3 interfaces.
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2027/01/01
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#ifdef HAVE_NETINET_IP6_H
#include <netinet/ip6.h>
#endif
#include <netinet/udp.h>
#include <linux/if_packet.h>
#include <sys/socket.h>

#include "bridge.h"
#include "endoor.h"
#include "pcap.h"
#include "log.h"
#include "tun.h"
#include "state.h"
#include "thread.h"
#include "estring.h"

#define SNAPLEN 4096


/*! This is an accept filter. It always returns FI_ACCEPT without any other
 * action.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer.
 * @param len Length of data in buffer.
 * @return The function returns FI_ACCEPT.
 */
int filter_accept(if_info_t *UNUSED(ii), char *UNUSED(buf), int UNUSED(len))
{
   return FI_ACCEPT;
}


/*! This is the filter for all frames arriving on the inside interface. If an
 * ARP request or reply is received, the IP address is extraced and set on the
 * tunnel interface.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer.
 * @param len Length of data in buffer.
 * @return The function returns FI_ACCEPT.
 */
int filter_in_inside(if_info_t *ii, char *buf, int len)
{
   struct ether_header *eh = (struct ether_header*) buf;
   struct ether_arp *ah;

   if (ntohs(eh->ether_type) == ETHERTYPE_ARP)
   {
      if (len < (int) sizeof(*eh) + (int) sizeof(*ah))
         return FI_ACCEPT;

      ah = (struct ether_arp*) (eh + 1);
      if (ah->arp_hrd == htons(ARPHRD_ETHER) && ah->arp_pro == htons(ETHERTYPE_IP) && (ah->arp_op == htons(ARPOP_REQUEST) || ah->arp_op == htons(ARPOP_REPLY)) && HWADDR_CMP(ii->hwclient, eh->ether_src))
      {
         proto_addr_t *pa = update_entry(&ii->mtbl, AF_PACKET, (char*) eh->ether_src, PA_CLIENT);
         update_entry(pa, AF_INET, (char*) ah->arp_spa, PA_CLIENT);
      }
   }

   return FI_ACCEPT;
}


/*! This s the filter for all frames incoming on the outside interface. All
 * packets are matched against the state table.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer.
 * @param len Length of data in buffer.
 * @return The function returns FI_ACCEPT if no state was found meaning that it
 * should be forwarded to the inside interface. FI_DROP is returned if a state
 * matched. The state is updated.
 */
int filter_in_outside(if_info_t *ii, char *buf, int len)
{
   if (update_state_if_exists(ii->st, (struct ether_header*) buf, len, INCOMING) < 0)
      return FI_ACCEPT;
   memset(buf, 0, ii->gate->off);
   return FI_DROP;
}


/*! This is the filter for all frames which go out on the tunnel interface. It
 * maintains the state table. Unsupported protocols are dropped.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer.
 * @param len Length of data in buffer.
 * @return The function returns FI_ACCEPT if a state could be maintained. If
 * the protocol is unsupported, FI_DROP is returned.
 */
int filter_out_tunnel(if_info_t *ii, char *buf, int len)
{
   struct ether_header *eh = (struct ether_header*) buf;

   if (ntohs(eh->ether_type) != ETHERTYPE_IP)
   {
      log_msg(LOG_INFO, "ethertype 0x%04x on %s not implemented yet", ntohs(eh->ether_type), ii->ifname);
      return FI_DROP;
   }

   pthread_mutex_lock(&ii->out->out->mutex);
   if (!ii->out->out->hwclient_valid)
   {
      pthread_mutex_unlock(&ii->out->out->mutex);
      log_msg(LOG_NOTICE, "no valid client address yet found on %s", ii->out->out->ifname);
      return FI_DROP;
   }
   HWADDR_COPY(buf + ETHER_ADDR_LEN, ii->out->out->hwclient);
   pthread_mutex_unlock(&ii->out->out->mutex);

   pthread_mutex_lock(&ii->out->mutex);
   if (!ii->out->router_valid)
   {
      pthread_mutex_unlock(&ii->out->mutex);
      log_msg(LOG_NOTICE, "no valid router address yet found on %s", ii->out->ifname);
      return FI_DROP;
   }
   HWADDR_COPY(buf, ii->out->hwrouter);
   pthread_mutex_unlock(&ii->out->mutex);

   if (update_state(ii->st, (struct ether_header*) buf, len, OUTGOING) < 0)
      return FI_DROP;

   return FI_ACCEPT;
}


/*! This function handles addresses within UDP protocols.
 * FIXME: Not implemented yet!
 * @param uh Pointer to UDP header.
 * @param len Length of UDP packet including the header.
 * @param dst Pointer to buffer....
 * @param size Size of buffer.
 * @return On success 0 is returned, otherwise -1.
 */
int handle_udp(const struct udphdr *uh, int len, const char *saddr, int family, proto_addr_t *pa)
{
   len -= sizeof(*uh);
   if (len < 0)
      return -1;

   if (uh->uh_sport == uh->uh_dport && uh->uh_dport == htons(138))
   {
   }

   // mDNS
   if (uh->uh_sport == uh->uh_dport && uh->uh_dport == htons(5353))
   {
      proc_dns_response((char*) (uh + 1), len, saddr, family, pa);
   }

   // NBNS
   if (uh->uh_dport == htons(137))
   {
      proc_nbns_reg((char*) (uh + 1), len, saddr, family, pa);
   }

   return 0;
}


/*! This is the basic frame processor.
 * It observes all incoming frames and updates the mac address table
 * accordingly.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer which should point to the beginning of an
 * Ethernet frame.
 * @param len Length of data in buffer.
 * @return The function returns FI_ACCEPT if the packet shall be forwarded and
 * FI_DROP of it shall be dropped. The latter case occurs for all outgoing
 * frames with the local address since promisious mode captures both directions
 * and not just incoming.
 */
int proc_src_addr(if_info_t *ii, const char *buf, int len)
{
   struct ether_header *eh = (struct ether_header*) buf;
   char *eh_data = (char*) (eh + 1);
   struct ether_arp *ah;
   struct iphdr *ih;
   struct ip6_hdr *i6h;
   struct icmp6_hdr *icmp6;
   int family = 0;
   void *addr;
   //char addrstr[32];
   int flags = 0;
   short vlan = 0;
   int ether_type;

   proto_addr_t *pa = NULL;
   char subaddr[PA_ADDR_LEN];
   int subfamily = 0;

   if (len < (int) sizeof(*eh))
   {
      log_msg(LOG_WARNING, "frame of %d bytes too short on %s", len, ii->ifname);
      return FI_ACCEPT;
   }
   len -= sizeof(*eh);

   addr = eh->ether_src;
   ether_type = ntohs(eh->ether_type);
   pa = update_entry(&ii->mtbl, AF_PACKET, addr, 0);

   // ignore own frames
   if (!HWADDR_CMP(ii->hwaddr, addr))
      return FI_DROP;

   if (ether_type == ETHERTYPE_VLAN)
   {
      if (len < 4)
      {
         log_msg(LOG_WARNING, "frame too short on %s", ii->ifname);
         return FI_ACCEPT;
      }
      len -= 4;

      short *vh = (short*) (eh + 1);
      vlan = ntohs(*vh++) & 0x0fff;
      ether_type = ntohs(*vh);
      eh_data += 4;
      pa = update_entry(pa, AF_VLAN, (char*) &vlan, 0);
   }

   switch (ether_type)
   {
      case ETHERTYPE_ARP:
         if (len < (int) sizeof(*ah))
            break;

         //log_msg(LOG_DEBUG, "%s: src = %s, ethertype = 0x%04x", ii->ifname, addrstr, ntohs(eh->ether_type));
         ah = (struct ether_arp*) eh_data;
         if (ah->arp_hrd == htons(ARPHRD_ETHER) && ah->arp_pro == htons(ETHERTYPE_IP) && (ah->arp_op == htons(ARPOP_REQUEST) || ah->arp_op == htons(ARPOP_REPLY)))
         {
            family = AF_INET;
            addr = ah->arp_spa;
            pa = update_entry(pa, family, addr, 0);
         }
         break;

      case ETHERTYPE_IP:
         if (len < (int) sizeof(*ih))
            break;
         ih = (struct iphdr*) eh_data;

         // ignore source 0.0.0.0
         if (ih->saddr ==INADDR_ANY)
            break;

         // ignore unicasts
         if ((eh->ether_dst[0] & 1) == 0)
            break;

         family = AF_INET;
         addr = &ih->saddr;
         pa = update_entry(pa, family, addr, 0);

         char *next = (char*) ih + ih->ihl * 4;
         len -= ih->ihl * 4;

         if (ih->protocol == IPPROTO_UDP)
         {
            handle_udp((struct udphdr*) next, len, addr, family, pa);
         }
         break;

      case ETHERTYPE_IPV6:
         if (len < (int) sizeof(*i6h))
            break;

         i6h = (struct ip6_hdr*) eh_data;
         // FIXME: unicast/multicast different the @IPv4 -> check code!
         // check for link local multicasts
         if (IN6_IS_ADDR_MC_LINKLOCAL(&i6h->ip6_dst) && !IN6_IS_ADDR_UNSPECIFIED(&i6h->ip6_src))
         {
            family = AF_INET6;
            addr = &i6h->ip6_src;
            // no break to further check NDP details (eg router)
         }
         // check for ICMPv6 (NDP)
         if (i6h->ip6_nxt == IPPROTO_ICMPV6)
         {
            if (len < (int) sizeof(*i6h) + (int) sizeof(*icmp6))
               break;

            if (IN6_IS_ADDR_UNSPECIFIED(&i6h->ip6_src))
               break;

            icmp6 = (struct icmp6_hdr*) (i6h + 1);
            switch (icmp6->icmp6_type)
            {
               case ND_ROUTER_ADVERT:
                  flags = PA_ROUTER;
                  // update ethernet address again to set router flag
                  update_entry(&ii->mtbl, AF_PACKET, (char*) eh->ether_src, flags);
                  /* fall through */
               case ND_NEIGHBOR_SOLICIT:
               case ND_NEIGHBOR_ADVERT:
               case ND_ROUTER_SOLICIT:
                  //log_msg(LOG_DEBUG, "%s: src = %s, icmp6_type = %d", ii->ifname, addrstr, icmp6->icmp6_type);
                  family = AF_INET6;
                  addr = &i6h->ip6_src;
            }
         }

         // update IPv6 address
         pa = update_entry(pa, family, addr, flags);

         // check for UDP
         if (i6h->ip6_nxt == IPPROTO_UDP || family == AF_INET6)
         {
            if (len < (int) sizeof(*i6h) + (int) sizeof(struct udphdr))
               break;

            handle_udp((struct udphdr*) (i6h + 1), len - sizeof(*i6h), addr, family, pa);
         }
         break;
   }

   return FI_ACCEPT;
}


/*! This function is a wrapper for write(2) outputting some log information in
 * case of error.
 * @param ii Pointer to interface info struct.
 * @param buf Pointer to data buffer.
 * @param len Length of data in buffer.
 * @return The function returns the number of bytes written or -1 in case of
 * error (see write(2)).
 */
int write_out(if_info_t *ii, const char *buf, int len)
{
   int wlen;

   if (ii->fd <= 0)
      return len;

   if ((wlen = write(ii->fd, buf + ii->off, len - ii->off)) == -1)
   {
      log_msg(LOG_ERR, "write() to %s failed: %s (%d bytes)", ii->ifname, strerror(errno), len - ii->off);
      return -1;
   }

   if (wlen < len - ii->off)
      log_msg(LOG_NOTICE, "short write() to %s: %d < %d", ii->ifname, wlen, len);
   /*else
      log_msg(LOG_DEBUG, "%d bytes written to fd %d", wlen, ii->out->fd);*/

   return wlen;
}
 

/*! This is the frame forwarder.
 * It receives frames, processes it through proc_src_addr() and then calls the
 * filter. If proc_src_addr() returns FI_DROP, the frame is dropped and the
 * next incoming frame is processed.
 * If proc_src_addr() returns FI_ACCEPT, the filter is called. If the filter
 * returns FI_ACCEPT the frame is forwarded to the interface defined as out. If
 * the filter returns FI_DROP, the frame is forwarded to the interface defined
 * as gate (if not NULL).
 * The bridge receiver is started in a thread by pthread_create(3). There is
 * one bridge receiver thread per interface (so 3 in total, 1 for inside, 1 for
 * outside, 1 for the tunnel).
 * @param p Pointer to an interface info struct.
 * @return The function returns NULL.
 */
void *bridge_receiver(void *p)
{
   if_info_t *ii = p;
   int len;
   char buf[SNAPLEN];

   // safety check
   if (ii == NULL)
      log_msg(LOG_EMERG, "ii == NULL"), exit(1);

   if (ii->filter == NULL)
      ii->filter = filter_accept;

   if (ii->off > (int) sizeof(buf))
      ii->off = sizeof(buf);

   inc_thread_cnt();

   // exit thread again if no input device
   if (ii->fd <= 0)
      return NULL;

   for (;;)
   {
      memset(buf, 0, ii->off);
      if (ii->recvmsg)
      {
         struct msghdr msg;
         char cmsgbuf[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
         struct iovec iov = {buf + ii->off, sizeof(buf) - ii->off};

         memset(&msg, 0, sizeof(msg));
         msg.msg_iov = &iov;
         msg.msg_iovlen = 1;
         msg.msg_control = &cmsgbuf;
         msg.msg_controllen = sizeof(cmsgbuf);

         if ((len = recvmsg(ii->fd, &msg, 0)) == -1)
         {
            log_msg(LOG_ERR, "recvmsg() on %s failed: %s. retrying soon...", ii->ifname, strerror(errno));
            sleep(10);
            continue;
         }

         // check for vlan tag
         for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg))
         {
            if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA)
            {
               struct tpacket_auxdata *aux = (struct tpacket_auxdata *)CMSG_DATA(cmsg);
               if (aux->tp_status & TP_STATUS_VLAN_VALID)
               {
                  // safety check for buffer size
                  if (len > (int) sizeof(buf) - ii->off - 4)
                     len = (int) sizeof(buf) - ii->off - 4;

                  // reinsert vlan tagging
                  memmove(buf + ii->off + 12 + 4, buf + ii->off + 12, len - 12);
                  *((short*) (buf + ii->off + 12)) = htons(aux->tp_vlan_tpid);
                  *((short*) (buf + ii->off + 14)) = htons(aux->tp_vlan_tci);
                  len += 4;
               }
               break;
            }
         }
      }
      else if ((len = read(ii->fd, buf + ii->off, sizeof(buf) - ii->off)) == -1)
      {
         log_msg(LOG_ERR, "read() on %s failed: %s. retrying soon...", ii->ifname, strerror(errno));
         sleep(10);
         continue;
      }

      if (!len)
      {
         log_msg(LOG_NOTICE, "received EOF on %s (fd = %d)", ii->ifname, ii->fd);
         // FIXME: terminate properly...or whatelse?
         return NULL;
      }

      len += ii->off;

      //log_msg(LOG_DEBUG, "%d bytes received on %s", len, ii->ifname);
      //log_hex(buf, len);

      save_packet(ii->wfd, buf, len);

      if (proc_src_addr(ii, buf, len) == FI_DROP)
         continue;

      if (ii->filter(ii, buf, len) == FI_DROP)
      {
         if (ii->gate != NULL)
         {
            log_msg(LOG_DEBUG, "diverting to %s", ii->gate->ifname);
            write_out(ii->gate, buf, len);
         }
         continue;
      }

      write_out(ii->out, buf, len);
   }

   return NULL;
}

