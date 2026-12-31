/* Copyright 2008-2026 Bernhard R. Fischer.
 *
 * This file is part of Endoor.
 *
 * OnionCat is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3 of the License.
 *
 * OnionCat is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Endoor. If not, see <http://www.gnu.org/licenses/>.
 */

/*! \file dns.c
 *  This file contains all code for the DNS packet decoding.
 *  These functions where originally written for OnionCat were taken from
 *  there (see ocatresolv.c).
 *
 *  \author Bernhard Fischer <bf@abenteuerland.at>
 *  \date 2026/12/30
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <string.h>
#include <stdint.h>
//#ifdef HAVE_ARPA_NAMESER_H
#include <arpa/nameser.h>
//#endif

#include "endoor.h"
#include "log.h"
#include "protoaddr.h"
#include "netbios.h"

/*! resolver error codes */
//! error in function parameters
#define OCRES_EPARAM -1
//! unexpected dns message id
#define OCRES_EID -2
//! format error in dns message
#define OCRES_EFORMAT -3
//! NXDOMAIN response
#define OCRES_ENXDOMAIN -4
//! any other RCODE in dns response
#define OCRES_ERCODE -5
//! internal hosts db error
#define OCRES_EHDB -6

//! max length of IPv6 rev name (1.2.3.4.....ip6.arpa.)
#define IP6REVLEN 74
//! max length of IPv4 rev name (123.123.123.123.in-addr.arpa.)
#define IP4REVLEN 30


/*! This function returns the length (number of bytes) of the raw dns name in a
 * dns message.
 * @param buf Pointer to the beginning of the name.
 * @param buflen Total number of bytes in the buffer.
 * @return The function returns the number of bytes of the name in the message
 * (including the terminating \0 for the root).
 * If the buffer is too small, i.e. there is no \0 at the end it returns buflen.
 * If it returns invalid data (0x40 - 0xbf) then number of bytes up to but
 * excluding the invalid character is returned.
 */
int oc_dn_len(const char *buf, int buflen)
{
   int len;
   uint8_t c;

   if (buf == NULL || buflen < 0)
      return 0;

   if (!buflen)
      return 0;

   for (len = 0; buflen > 0;)
   {
      c = *buf++;
      buflen--;
      len++;

      // check if it is the root
      if (!c)
         return len;

      if (c <= 0x3f)
      {
         // buffer too small
         if (buflen < c)
            return len + buflen;

         len += c;
         buflen -= c;
         buf += c;
         continue;
      }

      // check if it is a compressed name
      if ((c & 0xc0) == 0xc0)
      {
         if (buflen < 1)
            return len;

         return len + 1;
      }

      log_msg(LOG_ERR, "error in DNS name");
      return len - 1;
   }

   return len;
}


/*! Convert an IPv6 address to a DNS reverse name of the format
 * x.x.x.x...ip6.arpa suitable for a DNS query message.
 * @param in6addr Pointer to the IPv6 address.
 * @param dst Pointer to the destination buffer. The buffer must have at least
 * 74 (IP6REVLEN) bytes.
 */
void oc_ip6_ptr(const char *in6addr, char *dst)
{
   static char _dh[] = "0123456789abcdef";
   int i;

   for (i = 15; i >= 0; i--)
   {
      *dst++ = 1;
      *dst++ = _dh[in6addr[i] & 0xf];
      *dst++ = 1;
      *dst++ = _dh[(in6addr[i] >> 4) & 0xf];
   }
   strcpy(dst, "\003ip6\004arpa");
}


/*! Convert an IPv4 address to a DNS reverse name of the format
 * d.c.b.a.in-addr.arpa suitable for a DNS query message.
 * @param inaddr Pointer to the IPv4 address.
 * @param dst Pointer to the destination buffer. The buffer must have at least
 * 74 (IP4REVLEN) bytes.
 */
void oc_ip4_ptr(const char *inaddr, char *dst)
{
   char buf[4];
   int i, len;

   for (i = 3; i >= 0; i--)
   {
      len = snprintf(buf, sizeof(buf), "%d", inaddr[i] & 0xff);
      *dst++ = len;
      memcpy(dst, buf, len);
      dst += len;
   }
   strcpy(dst, "\007in-addr\004arpa");
}


/*! Determine the length of a label, i.e. the number of characters until a '.'
 * or '\0' character is found. The separating character is not included in the
 * result.
 * @param s Pointer to a \0-terminated string.
 * @return Returnes the number of chars to the next '.' or '\0'. The return
 * value always is >= 0.
 */
int oc_label_len(const char *s)
{
   const char *t;

   t = strchr(s, '.');
   return t == NULL ? (int) strlen(s) : t - s;
}


/*! This function converts a DNS name in the regular form (xyz.example.com) to
 * the format suitable for a dns message.
 * @param name Pointer to the name (source).
 * @param buf Pointer to the destination.
 * @param len Bytes available in buf.
 * @return The function returns the total length of the final message name
 * including the terminating \0 (the root). On error, -1 is returned.
 */
int oc_name_dn(const char *name, char *buf, int len)
{
   int llen, dlen;

   // safety check
   if (name == NULL || buf == NULL || len < 1)
      return -1;

   // skip leading '.'s
   for (; *name == '.'; name++);

   for (dlen = 0; len > 0;)
   {
      // get length of label
      if ((llen = oc_label_len(name)) > 63)
         return -1;

      // check if there is enough space in the destination buffer
      if (len < llen + 2)
         return -1;

      // store label length
      *buf++ = llen;
      dlen++;

      // check if it was the last label
      if (!llen)
         break;

      // store label
      memcpy(buf, name, llen);
      buf += llen;
      dlen += llen;
      // decrease buffer length counter
      len -= llen + 1;
      name += llen;
      if (*name != '\0')
         name++;
   }

   return dlen;
}


#define MAX_DECOMPRESS_LEVEL 10
/*! This function decodes a name as found in a dns message into a regular dns
 * name aaa.bbb.tld.
 * @param level Level of recursion (entry level = 0).
 * @param msg Pointer to the beginning of the message.
 * @param msglen Length of the message in bytes.
 * @param dn Pointer to name within the message to decode.
 * @param buf Pointer to the destination buffer.
 * @param len Size of the destination buffer.
 * @return The function returns the length of the decoded string. The string
 * may not necessarily be \0-terminated.
 */
static int oc_dn_name0(int level, const char *msg, int msglen, const char *dn, char *buf, int len)
{
   int dnlen, wlen;
   uint8_t c;

   // take care on endless recursion (cyclic compression dependency)
   if (level > MAX_DECOMPRESS_LEVEL)
   {
      log_msg(LOG_WARNING, "maximum recursion level, probably malicious dns response");
      return 0;
   }

   // get max dn length
   dnlen = msglen - (dn - msg);
   // make sure dn does not point behind the message
   if (dnlen <= 0)
      return 0;

   for (wlen = 0; len > 0 && dnlen > 0;)
   {
      c = *dn++;
      dnlen--;

      if (!c)
      {
         *buf = '\0';
         // this is the only successful return from this function
         return wlen;
      }

      // check if it is a regular label
      if (c <= 0x3f)
      {
         if (wlen)
         {
            *buf++ = '.';
            len--;
            wlen++;
         }

         // check if dest buffer is long enough
         if (len <= c || dnlen < c)
         {
            if (len < c)
               c = len;
            if (len == c)
               c--;
            if (dnlen < c)
               c = dnlen;
            memcpy(buf, dn, c);
            buf[c] = '\0';
            return wlen + c;
         }

         // copy label to dest buffer and handle counters
         memcpy(buf, dn, c);
         buf += c;
         len -= c;
         dn += c;
         dnlen -= c;
         wlen += c;
         continue;
      }

      // if it is a compressed label, recurse
      if ((c & 0xc0) == 0xc0)
      {
         if (wlen)
         {
            *buf++ = '.';
            len--;
            wlen++;
         }
         return oc_dn_name0(level + 1, msg, msglen, msg + *((unsigned char*) dn) + ((c & 0x3f) << 8), buf, len) + wlen;
      }
   }

   return wlen;
}


/*! This function decodes a name as found in a dns message into a regular dns
 * name aaa.bbb.tld.
 * @param msg Pointer to the beginning of the message.
 * @param msglen Length of the message in bytes.
 * @param dn Pointer to name within the message to decoded.
 * @param buf Pointer to the destination buffer.
 * @param len Size of the destination buffer.
 * @return The function returns the length of the decoded string which is
 * always 0 <= ret < len.
 */
int oc_dn_name(const char *msg, int msglen, const char *dn, char *buf, int len)
{
   // safety check
   if (buf == NULL || len <= 0 || dn == NULL)
      return 0;

   if (msg == NULL)
      msg = dn;

   int n = oc_dn_name0(0, msg, msglen, dn, buf, len);

   // safety check for \0 termination
   if (n >= len)
   {
      n = len - 1;
      buf[n] = '\0';
   }

   return n;
}


/*! This function processes the records found in the answer section of (m)DNS
 * responses. It looks for PTR records and if the reverse name mapped to saddr
 * matches it copies the decoded name to which the PTR points into subaddr and
 * sets *subfamily to 5353.
 * @param buf Pointer to the received message.
 * @param msglen Length of the message in bytes.
 * @param orig_id Expected id (which was set in the original query).
 * @param org_addr Address which was queried.
 * @param ns_src Source of the name server which was queried.
 * @return On success, the function returns 0. On error a negative value is
 * returned which allows to distinguish the kind of error. The error is one of
 * OCRES_Exxx which are defined above.
 */
int proc_dns_response(const char *buf, int msglen, const char *saddr, int family, proto_addr_t *pa)
{
   HEADER *dh;
   int n, omsglen;

   // safety check
   if (buf == NULL || msglen < (int) sizeof(*dh))
      return OCRES_EPARAM;

   // init pointers
   dh = (HEADER*) buf;
   buf = (char*) (dh + 1);
   omsglen = msglen;
   msglen -= sizeof(*dh);

   if (!dh->qr || dh->opcode != QUERY)
   {
      //log_msg(LOG_DEBUG, "DNS is not response");
      return OCRES_EFORMAT;
   }

   if (dh->rcode != NOERROR)
   {
      log_msg(LOG_DEBUG, "DNS contains error: %d", dh->rcode);
      return OCRES_ERCODE;
   }

   if (!dh->aa)
   {
      log_msg(LOG_DEBUG, "DNS response is not authoritative");
      return OCRES_EFORMAT;
   }

   if (dh->qdcount)
   {
      log_msg(LOG_DEBUG, "DNS response contains queries");
      return OCRES_EFORMAT;
   }

   // create reverse name for received sender IP
   char target_dn[128], target_name[256];
   if (family == AF_INET)
      oc_ip4_ptr(saddr, target_dn);
   else if (family == AF_INET6)
      oc_ip6_ptr(saddr, target_dn);
   else
      return 0;
   oc_dn_name(NULL, sizeof(target_dn), target_dn, target_name, sizeof(target_name));

   // decode answers RRs
   for (int i = 0; i < ntohs(dh->ancount); i++)
   {
      char name[256], ptr[256];

      n = oc_dn_len(buf, msglen);

      unsigned type = ntohs(*((uint16_t*) &buf[n]));
      //unsigned class = ntohs(*((uint16_t*) &buf[n + 2])) & 0x7fff;
      //unsigned cflush = ntohs(*((uint16_t*) &buf[n + 2])) & 0x8000;
      //unsigned ttl = ntohl(*((uint32_t*) &buf[n + 4]));
      unsigned dlen = ntohs(*((uint16_t*) &buf[n + 8]));
      const char *data = buf + n + 10;

      if (type == T_PTR)
      {
         oc_dn_name((char*) dh, omsglen, buf, name, sizeof(name));
         if (!strcasecmp(name, target_name))
         {
            oc_dn_name((char*) dh, omsglen, data, ptr, sizeof(ptr));
            log_msg(LOG_INFO, "found PTR %s for NAME %s", ptr, name);
            update_entry(pa, AF_MDNS, ptr, 0);
            //strlcpy(subaddr, ptr, PA_ADDR_LEN);
            //*subfamily = AF_MDNS;
         }
      }
      else if ((type == T_A && family == AF_INET) || (type == T_AAAA && family == AF_INET6))
      {
         if ((int) dlen == addr_size(family) && !addr_cmp(saddr, data, family))
         {
            oc_dn_name((char*) dh, omsglen, buf, name, sizeof(name));
            log_msg(LOG_INFO, "found %s %s", type == T_AAAA ? "AAAA" : "A", name);
            update_entry(pa, AF_MDNS, name, 0);
         }
      }

      buf += n + 10 + dlen;
      msglen -= n + 10 + dlen;
   }

   return 0;
}


/*! This function processes NetBIOS Name Service (NBNS) registration.
 * If the source address matches it adds a new name with type 137.
 * @param buf Pointer to the received message.
 * @param msglen Length of the message in bytes.
 * @param orig_id Expected id (which was set in the original query).
 * @param org_addr Address which was queried.
 * @param ns_src Source of the name server which was queried.
 * @return On success, the function returns 0. On error a negative value is
 * returned which allows to distinguish the kind of error. The error is one of
 * OCRES_Exxx which are defined above.
 */
int proc_nbns_reg(const char *buf, int msglen, const char *saddr, int family, proto_addr_t *pa)
{
   HEADER *dh;
   int n, omsglen;
   char name[PA_ADDR_LEN];

   // safety check
   if (buf == NULL || msglen < (int) sizeof(*dh))
      return OCRES_EPARAM;

   // init pointers
   dh = (HEADER*) buf;
   buf = (char*) (dh + 1);
   omsglen = msglen;
   msglen -= sizeof(*dh);

   if (dh->qr || dh->opcode != 5)
   {
      //log_msg(LOG_DEBUG, "DNS is not response");
      return OCRES_EFORMAT;
   }

   if (ntohs(dh->qdcount) != 1 || dh->ancount || dh->nscount)
   {
      log_msg(LOG_DEBUG, "NBNS registration contains ill qdcount");
      return OCRES_EFORMAT;
   }

   // get query name length and skip query data
   n = oc_dn_len(buf, msglen);
   buf += n + 4;
   msglen -= n + 4;

   // decode additional RRs
   for (int i = 0; i < ntohs(dh->arcount); i++)
   {
      n = oc_dn_len(buf, msglen);

      unsigned type = ntohs(*((uint16_t*) &buf[n]));
      //unsigned class = ntohs(*((uint16_t*) &buf[n + 2])) & 0x7fff;
      //unsigned cflush = ntohs(*((uint16_t*) &buf[n + 2])) & 0x8000;
      //unsigned ttl = ntohl(*((uint32_t*) &buf[n + 4]));
      unsigned dlen = ntohs(*((uint16_t*) &buf[n + 8]));
      const char *data = buf + n + 10;

      // check for type NB
      if (type == 32)
      {
         char nbname[PA_ADDR_LEN];
         int l, flags, nlen;

         oc_dn_name((char*) dh, omsglen, buf, name, sizeof(name));
         // first label should be always of length 0x20 (32)
         if (oc_label_len(name) == 0x20)
         {
            // decode first NetBIOS-encoded 1st label
            if (decode_nblabel(name, 0x20, nbname, sizeof(nbname)) == 16)
            {
               // remove trailing spaces
               l = normalize_nblabel(nbname, 16, &flags);
               // copy scope (if available)
               strlcpy(nbname + l, name + 0x20, PA_ADDR_LEN - 0x20);
               log_msg(LOG_INFO, "found NB registration %s", nbname);
               update_entry(pa, AF_NBNS, nbname, flags << 16);
            }
            else
               log_msg(LOG_INFO, "NB name '%s' looks invalid", name + 1);
         }
         else
            log_msg(LOG_INFO, "NB name '%s' looks invalid", name + 1);
      }

      buf += n + 10 + dlen;
      msglen -= n + 10 + dlen;
   }

   return 0;
}

