#ifndef WISP_P_H
#define WISP_P_H

#include <stdint.h>
#include "config.h"

// WISP-P core evaluation: Seed (16 bytes) -> Hash output (N field elements)
void wisp_p_evaluate_core(const uint8_t *s, uint32_t *y);

#endif // WISP_P_H