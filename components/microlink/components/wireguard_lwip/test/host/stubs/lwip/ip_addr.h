#ifndef HOST_LWIP_IP_ADDR_H
#define HOST_LWIP_IP_ADDR_H
#include "lwip/arch.h"
typedef struct { u32_t addr; } ip4_addr_t;
typedef struct { u32_t addr[4]; u8_t type; } ip_addr_t;
#endif
