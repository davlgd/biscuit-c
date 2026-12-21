#ifdef BISCUIT_ATTENUATION
#ifndef UINTPTR_MAX
#error "BISCUIT_ATTENUATION requires uintptr_t for buffer overlap checks"
#endif

static int bs_intersects(bs_span x, bs_span y) {
  uintptr_t a = (uintptr_t)x.p, b = (uintptr_t)y.p;
  if (x.n == 0U || y.n == 0U)
    return 0;
  return a <= b ? b - a < x.n : a - b < y.n;
}

static int bs_delegation_blocked(bs_span sig, const bs_revocation_id *ids,
                                 size_t count) {
  size_t i;
  for (i = 0; i < count; i++) {
    if (bs_span_eq(sig, bs_span_make(ids[i].bytes, 64U)))
      return 1;
  }
  return 0;
}

/* Require the authority, first-party blocks and one canonical trailing
 * nextSecret. No part of the proof may enter the prefix copied to output. */
static bs_status bs_open_prefix(bs_span parent, const bs_token *t,
                                bs_span *out) {
  bs_cursor c = bs_cursor_make(parent);
  bs_pb_field field;
  uint8_t tag, len;
  size_t i;
  if (t->sealed || t->has_root_key_id)
    return BS_ERR_UNSUPPORTED;
  for (i = 0; i < t->block_count; i++) {
    if (t->blocks[i].has_external || !bs_pb_next(&c, &field) ||
        field.number !=
            (i == 0U ? BS_F_BISCUIT_AUTHORITY : BS_F_BISCUIT_BLOCKS) ||
        field.wire != BS_PB_BYTES)
      return BS_ERR_UNSUPPORTED;
  }
  if (bs_cursor_left(&c) != 36U || !bs_span_slice(parent, 0, c.off, out) ||
      !bs_pb_next(&c, &field) || field.number != BS_F_BISCUIT_PROOF ||
      field.wire != BS_PB_BYTES || !bs_cursor_done(&c) || t->proof.n != 32U ||
      field.bytes.n != 34U || !bs_span_at(field.bytes, 0, &tag) ||
      !bs_span_at(field.bytes, 1, &len) || tag != 10U || len != 32U)
    return BS_ERR_MALFORMED;
  return BS_OK;
}

static bs_status bs_make_child(const bs_token *chain, bs_span root,
                               const bs_revocation_id *revoked, size_t count,
                               bs_span fresh, bs_sign_fn sign, bs_writer *w,
                               bs_span prefix) {
  /* biscuit-auth 7: block version 3, query(27), operation(3), read(0).
   * SignedBlock is 126 bytes. The following Proof is 66 bytes. */
  static const uint8_t read_check[] = {24, 3,  50, 14, 10, 12, 10, 2,  8,
                                       27, 18, 6,  8,  3,  18, 2,  24, 0};
  uint8_t pub[32] = {0}, signature[64] = {0}, seal[64] = {0}, alg[4], ver[4];
  bs_span parts[BS_MAX_SIG_PARTS];
  bs_signed_block child = {0};
  size_t n = 0, i;
  bs_status st;
  for (i = 0; i < chain->block_count; i++) {
    if (bs_delegation_blocked(chain->blocks[i].signature, revoked, count))
      return BS_ERR_DISABLED;
  }
  st = bs_ed25519_public_from_secret(fresh, pub);
  if (st != BS_OK)
    return st;
  child.next_key.alg = BS_ALG_ED25519;
  child.next_key.key = bs_span_make(pub, sizeof pub);
  if (bs_span_eq(root, child.next_key.key))
    return BS_ERR_ARGUMENT;
  for (i = 0; i < chain->block_count; i++) {
    if (bs_span_eq(chain->blocks[i].next_key.key, child.next_key.key))
      return BS_ERR_ARGUMENT;
  }
  child.version = 1U;
  child.block = bs_span_make(read_check, sizeof read_check);
  st =
      bs_block_payload(&child, chain->blocks[chain->block_count - 1U].signature,
                       0, ver, alg, parts, &n);
  if (st != BS_OK)
    return st;
  if (sign(chain->proof, parts, n, signature) != BS_OK)
    return BS_ERR_PROVIDER;
  child.signature = bs_span_make(signature, sizeof signature);
  if (bs_delegation_blocked(child.signature, revoked, count))
    return BS_ERR_DISABLED;
  parts[0] = child.block;
  parts[1] = bs_span_make(alg, sizeof alg);
  parts[2] = child.next_key.key;
  parts[3] = child.signature;
  if (sign(fresh, parts, 4U, seal) != BS_OK)
    return BS_ERR_PROVIDER;
  bs_put_span(w, prefix);
  bs_put_span(w, bs_span_make("\x1a\x7e\x0a\x12", 4U));
  bs_put_span(w, child.block);
  bs_put_span(w, bs_span_make("\x12\x24\x08\x00\x12\x20", 6U));
  bs_put_span(w, child.next_key.key);
  bs_put_span(w, bs_span_make("\x1a\x40", 2U));
  bs_put_span(w, child.signature);
  bs_put_span(w, bs_span_make("\x28\x01\x22\x42\x12\x40", 6U));
  bs_put_span(w, bs_span_make(seal, sizeof seal));
  return bs_writer_overflow(w) ? BS_ERR_NOMEM : BS_OK;
}

BS_API bs_delegation bs_seal_for_read(bs_span parent, bs_span root,
                                      const bs_revocation_id *revoked,
                                      size_t count, bs_span fresh,
                                      bs_sign_fn sign, void *storage,
                                      size_t capacity, void *out,
                                      size_t out_capacity) {
  bs_delegation result = {BS_ERR_ARGUMENT, 0U};
  bs_arena arena;
  bs_token token;
  bs_writer writer;
  bs_span prefix, inputs[4], buffer, output;
  bs_request req = bs_request_default();
  bs_diagnostics info = {0};
  size_t i, blocks;
  if (parent.p == NULL || root.p == NULL || root.n != 32U || fresh.p == NULL ||
      fresh.n != 32U || storage == NULL || out == NULL || sign == NULL ||
      (count != 0U && revoked == NULL))
    return result;
  if (count > 256U || parent.n > 8192U - 160U) {
    result.status = BS_ERR_LIMIT;
    return result;
  }
  if (out_capacity < parent.n + 160U) {
    result.status = BS_ERR_NOMEM;
    return result;
  }
  buffer = bs_span_make(storage, capacity);
  output = bs_span_make(out, out_capacity);
  if (bs_intersects(buffer, output))
    return result;
  inputs[0] = parent;
  inputs[1] = root;
  inputs[2] = fresh;
  inputs[3] = bs_span_make(revoked, count * sizeof *revoked);
  for (i = 0; i < 4U; i++) {
    if (bs_intersects(buffer, inputs[i]) || bs_intersects(output, inputs[i]))
      return result;
  }
  for (i = 0; i < count; i++)
    if (revoked[i].length != 64U)
      return result;
  result.status = bs_arena_init(&arena, storage, capacity);
  if (result.status != BS_OK)
    return result;
  req.root.alg = BS_ALG_ED25519;
  req.root.key = root;
  req.token = parent;
  req.external_algorithms = 0U;
  req.max_blocks = BS_MAX_BLOCKS < 8U ? BS_MAX_BLOCKS : 8U;
  result.status = bs_request_chain(&req, &arena, &token, &info);
  if (result.status != BS_OK)
    return result;
  blocks = token.block_count;
  if (blocks >= req.max_blocks) {
    result.status = BS_ERR_LIMIT;
    return result;
  }
  result.status = bs_open_prefix(parent, &token, &prefix);
  if (result.status != BS_OK)
    return result;
  result.status = bs_writer_init(&writer, out, out_capacity);
  if (result.status != BS_OK)
    return result;
  result.status =
      bs_make_child(&token, root, revoked, count, fresh, sign, &writer, prefix);
  if (result.status == BS_OK) {
    bs_arena_reset(&arena);
    req.token = bs_span_make(out, bs_writer_len(&writer));
    result.status = bs_request_chain(&req, &arena, &token, &info);
    if (result.status == BS_OK &&
        (!token.sealed || token.block_count != blocks + 1U ||
         req.token.n != parent.n + 160U))
      result.status = BS_ERR_MALFORMED;
  }
  if (result.status == BS_OK)
    result.length = bs_writer_len(&writer);
  else if (bs_writer_len(&writer) > 0U)
    memset(out, 0, bs_writer_len(&writer));
  return result;
}
#endif
