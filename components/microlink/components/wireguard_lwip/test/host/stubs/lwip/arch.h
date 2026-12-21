/* Host stand-in for the lwIP types that wireguard.h names. */
#ifndef HOST_LWIP_ARCH_H
#define HOST_LWIP_ARCH_H
#include <stdint.h>
typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef uint32_t u32_t;
typedef int8_t err_t;
#endif
