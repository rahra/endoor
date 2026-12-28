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

/*! \file http.h
 * Header file for the HTTP handler.
 *
 *  \author Bernhard R. Fischer <bf@abenteuerland.at>
 *  \date 2026/12/28
 */

#ifndef HTTP_H
#define HTTP_H


//! default listening port number
#define DEF_PORT 8080

//! HTTP methods
#define METHOD_GET 1
#define METHOD_HEAD 2

//! authentication bearer
extern char *bearer_;

// prototypes
void *handle_http(void*);


#endif

