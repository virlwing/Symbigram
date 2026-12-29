/*
 * Engine-local forwarder for the VoIP HAL.
 *
 * Symbian's SDK ships an unrelated epoc32/include/hal.h (the HAL library) and
 * the S60 include path can put that header ahead of third_party/tgvoip.  A
 * quoted #include "hal.h" from an engine header is searched in this directory
 * first, so this forwarder guarantees that engine code sees the VoIP HAL and
 * not the SDK's HAL API.  It also helps host builds and the S60 bridge use the
 * same resolution order.
 */
#ifndef TGVOIP_ENGINE_HAL_FORWARD_H
#define TGVOIP_ENGINE_HAL_FORWARD_H

#include "../hal.h"

#endif /* TGVOIP_ENGINE_HAL_FORWARD_H */
