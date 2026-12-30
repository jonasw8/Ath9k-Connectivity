#pragma once
#include <stddef.h>
#include <stdint.h>
#define kCCPBKDF2 2
#define kCCPRFHmacAlgSHA1 1
int CCKeyDerivationPBKDF(uint32_t,const char *,size_t,const uint8_t *,size_t,uint32_t,unsigned,uint8_t *,size_t);
