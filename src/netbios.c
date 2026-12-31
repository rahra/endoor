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

/*! \file netbios.c
 * This file contains the Netbios packet and name decoder.
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2026/12/31
 */

#include <stdio.h>
#include <stdint.h>

#include "netbios.h"


static int nb_char_valid(char c)
{
   return c >= 'A' && c <= 'P';
}


/*! This function decodes a NetBIOS name given in src of length slen into the
 * buffer dst. slen must be an even number because of the encoding algorithm.
 * The size of the destionation buffer dst given by dsize must be at least of
 * slen * 2 + 1 bytes. The result in dst will be \0-terminated. The function
 * will never write more than dsize bytes to dst.
 * @param src Pointer to the source buffer.
 * @param slen Bytes within src to decode.
 * @param dst Pointer to the destination buffer.
 * @param dsize Size of dst.
 * @return The function will return the number of bytes written to dst
 * excluding the \0-termination. In case of error a negative value will be
 * returned. -1 indicates a parameter problem, either src is NULL, slen is an
 * odd number or the destination buffer is too small. -2 is returned if the
 * input buffer contains illegal characters.
 */
int decode_nblabel(const char *src, int slen, char *dst, int dsize)
{
   int dlen;

   //safety check
   if (src == NULL || slen & 1 || dsize <= slen >> 1)
      return -1;

   for (dlen = 0; slen > 0; slen -= 2, src += 2, dst++, dlen++)
   {
      if (!nb_char_valid(src[0]) || !nb_char_valid(src[1]))
         return -2;

      *dst = (src[0] - 'A') << 4 | (src[1] - 'A');
   }

   *dst = '\0';

   return dlen;
}


/*! This function strips trailing spaces from the a NB label, i.e. overwrites
 * them with \0. The flags which are found in the last byte (label[15] or
 * written to flags (if not NULL). The function returns the number of bytes
 * after conversion.
 * @param label Pointer to a NB label.
 * @param len Length of label which should usually be 16. If len is != 16 the
 * function does nothing and returns len unaltered and set flags to -1 if not
 * NULL.
 * @param flags Pointer to integer to receive the flags of the label (which are
 * found in the last byte).
 * @return The function returns the length of the final label.
 */
int normalize_nblabel(char *label, int len, int *flags)
{
   // safety check
   if (label == NULL)
      return 0;

   if (len != 16)
   {
      if (flags != NULL)
         *flags = -1;
      return len;
   }

   len--;
   if (flags != NULL)
      *flags = 0xff & label[len];

   label[len] = '\0';
   for (; len > 0;)
   {
      if (label[len - 1] != ' ')
         break;
      label[--len] = '\0';
   }

   return len;
}


#ifdef TEST_NETBIOS_DECODE
#include <string.h>
int main()
{
   const char *name1 = "FHEPFCELEHFCEPFFFACACACACACACAAA";
   const char *name2 = "EEEFFDELFEEPFACNEDEHEPEBFFDGDBCA";
   int e, f;
   char buf[256];

   e = decode_nblabel(name1, strlen(name1), buf, sizeof(buf));
   printf("'%s'(%d) 0x%02x\n", buf, e, buf[15]);
   e = normalize_nblabel(buf, e, &f);
   printf("'%s'(%d) 0x%02x\n", buf, e, f);
   e = decode_nblabel(name2, strlen(name2), buf, sizeof(buf));
   printf("'%s'(%d) 0x%02x\n", buf, e, buf[15]);
   e = normalize_nblabel(buf, e, &f);
   printf("'%s'(%d) 0x%02x\n", buf, e, f);

}
#endif
