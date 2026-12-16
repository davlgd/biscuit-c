/* Link a host translation unit against a separately compiled header. */
#include "biscuits.h"
#include <stdlib.h>

int main(void) {
  bs_request request = bs_request_default();
  bs_decision decision;
  bs_limits defaults = bs_limits_default();
  bs_limits small = bs_limits_small();
  bs_limits tiny = bs_limits_tiny();
  bs_diagnostics info;
  bs_revocation_id id;
  bs_decision extended = bs_verify_and_authorize_ex(&request, NULL, 0U, &info);
  if (bs_limits_micro().max_terms >= tiny.max_terms ||
      extended.status != BS_ERR_ARGUMENT || info.stage != BS_STAGE_INPUT ||
      bs_verified_revocation_id(&request, 0U, NULL, 0U, &id) !=
          BS_ERR_ARGUMENT ||
      id.length != 0U) {
    return EXIT_FAILURE;
  }
  if (request.algorithms != BS_ALLOW_ED25519 ||
      request.max_blocks != BS_MAX_BLOCKS ||
      request.limits.max_terms != defaults.max_terms ||
      small.max_terms >= defaults.max_terms ||
      tiny.max_terms >= small.max_terms) {
    return EXIT_FAILURE;
  }
  request.limits = small;
  decision = bs_verify_and_authorize(&request, NULL, 0U);
  if (decision.status != BS_ERR_ARGUMENT ||
      decision.kind != BS_DECISION_ERROR || decision.has_policy ||
      decision.failed_count != 0U || decision.arena_peak != 0U) {
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
