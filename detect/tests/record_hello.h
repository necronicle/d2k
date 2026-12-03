/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* Fixed input for the offline record search and its scheduler integration test. */
#ifndef D2K_TEST_RECORD_HELLO_H
#define D2K_TEST_RECORD_HELLO_H
#include <stdint.h>
static const uint8_t record_hello_fixture[167] = {
    [0]=22,[1]=3,[2]=3,[4]=162,[5]=1,[8]=158,[9]=3,[10]=3,
    [45]=2,[46]=0x13,[47]=1,[48]=1,[51]=115,[55]=7,[57]=5,
    [60]=2,[61]='a',[62]='a',[64]=21,[66]=100
};
#endif
