/* One request owns its entire arena. No view escapes this call. */
BS_API bs_request bs_request_default(void) {
  bs_request r = {0};
  r.limits = bs_limits_default();
  r.algorithms = BS_ALLOW_ED25519;
  r.external_algorithms = BS_KNOWN_ALGORITHMS;
  r.max_blocks = BS_MAX_BLOCKS;
  r.max_token_bytes = SIZE_MAX;
  return r;
}

static bs_status bs_request_externs(const bs_request *r, bs_world *w,
                                    bs_symtab *syms, bs_arena *a) {
  bs_extern *entries;
  size_t i;
  if (r->function_count == 0U) {
    return BS_OK;
  }
  entries = (bs_extern *)bs_arena_array(a, r->function_count, sizeof(bs_extern),
                                        BS_ALIGN_MAX);
  if (entries == NULL) {
    return BS_ERR_NOMEM;
  }
  for (i = 0; i < r->function_count; i++) {
    const bs_function *fn = &r->functions[i];
    bs_status st;
    if (fn->name.p == NULL || fn->name.n == 0U || fn->fn == NULL) {
      return BS_ERR_ARGUMENT;
    }
    st = bs_symtab_intern(syms, fn->name, &entries[i].name);
    if (st != BS_OK) {
      return st;
    }
    entries[i].fn = fn->fn;
    entries[i].ctx = fn->ctx;
  }
  return bs_world_set_externs(w, entries, r->function_count);
}

static int bs_record_size(size_t n) {
#ifdef BISCUITS_WITH_P384
  return n >= 8U && n <= BS_EC_MAX_DER;
#else
  return n == BS_ED25519_SIG_LEN;
#endif
}

static bs_status bs_request_evaluate(const bs_request *r, bs_arena *a,
                                     bs_decision *out, bs_diagnostics *info) {
  bs_token token;
  bs_tables tables;
  bs_tables *per_block;
  bs_symtab syms;
  bs_world world = {0};
  bs_verdict v;
  size_t i;
  bs_status st;
  if (r == NULL || r->token.p == NULL || r->authorizer.p == NULL ||
      r->root.key.p == NULL || (r->revoked_count > 0U && r->revoked == NULL) ||
      (r->function_count > 0U && r->functions == NULL)) {
    return BS_ERR_ARGUMENT;
  }
  if (((r->algorithms | r->external_algorithms) & ~BS_KNOWN_ALGORITHMS) != 0U) {
    return BS_ERR_ARGUMENT;
  }
  if (r->token.n > r->max_token_bytes || r->max_blocks == 0U) {
    return BS_ERR_LIMIT;
  }
  st = bs_algorithm_status(r->root.alg, r->algorithms);
  if (st != BS_OK) {
    return st;
  }
  if (r->root.key.n != (r->root.alg == BS_ALG_ED25519
                            ? BS_ED25519_PUBKEY_LEN
                            : bs_secret_width(r->root.alg) + 1U)) {
    return BS_ERR_ARGUMENT;
  }
  info->stage = BS_STAGE_PARSE;
  st = bs_parse_limited(a, r->token, &token, r->algorithms,
                        r->external_algorithms, r->max_blocks, r->root.alg);
  if (st != BS_OK) {
    return st;
  }
  info->stage = BS_STAGE_VERIFY;
  st = bs_verify_chain(&token, r->root);
  if (st != BS_OK) {
    return st;
  }
  info->stage = BS_STAGE_REVOCATION;
  for (i = 0; i < r->revoked_count; i++) {
    if (r->revoked[i].p == NULL || !bs_record_size(r->revoked[i].n)) {
      return BS_ERR_ARGUMENT;
    }
  }
  for (i = 0; r->revoked_count > 0U && i < token.block_count; i++) {
    bs_span id = bs_token_revocation_id(&token, i);
    size_t entry;
    for (entry = 0; entry < r->revoked_count; entry++) {
      if (bs_span_eq(r->revoked[entry], id)) {
        info->has_block = 1;
        info->block = i;
        out->kind = BS_DECISION_REVOKED;
        return BS_OK;
      }
    }
#ifdef BISCUITS_WITH_P384
    {
      bs_public_key signer = i == 0U ? r->root : token.blocks[i - 1U].next_key;
      if (signer.alg != BS_ALG_ED25519) {
        int match = 0;
        st = bs_ec_revoked(signer, id, r->revoked, r->revoked_count, &match);
        if (st != BS_OK) {
          return st;
        }
        if (match) {
          info->has_block = 1;
          info->block = i;
          out->kind = BS_DECISION_REVOKED;
          return BS_OK;
        }
      }
    }
#endif
  }

  info->stage = BS_STAGE_TABLES;
  st = bs_tables_build(a, &token, &tables);
  if (st != BS_OK) {
    return st;
  }
  per_block = (bs_tables *)bs_arena_array(a, token.block_count,
                                          sizeof(bs_tables), BS_ALIGN_MAX);
  if (per_block == NULL) {
    return BS_ERR_NOMEM;
  }
  for (i = 0; i < token.block_count; i++) {
    if (token.blocks[i].has_external) {
      st = bs_tables_build_block(a, token.blocks[i].block, &per_block[i]);
      if (st != BS_OK) {
        return st;
      }
    } else {
      per_block[i] = tables;
    }
  }
  info->stage = BS_STAGE_POOLS;
  st = bs_symtab_init(&syms, a, &tables.symbols, r->limits.max_syms);
  if (st == BS_OK) {
    st = bs_world_init(&world, a, &tables, token.block_count, &r->limits);
  }
  if (st == BS_OK) {
    st = bs_request_externs(r, &world, &syms, a);
  }
  for (i = 0; st == BS_OK && i < token.block_count; i++) {
    info->stage = BS_STAGE_FACTS;
    info->has_block = 1;
    info->block = i;
    st = bs_world_load_facts(&world, &syms, &per_block[i].symbols,
                             token.blocks[i].block, i);
  }
  for (i = 0; st == BS_OK && i < token.block_count; i++) {
    info->stage = BS_STAGE_LOGIC;
    info->has_block = 1;
    info->block = i;
    st = bs_world_load_logic(&world, &syms, &per_block[i].symbols, &token,
                             &per_block[i], token.blocks[i].block, i);
  }
  if (st == BS_OK) {
    info->stage = BS_STAGE_POLICY;
    info->has_block = 0;
    st = bs_world_parse(&world, &syms, a, r->authorizer, BS_MAX_BLOCKS, &token,
                        &tables);
  }
  if (st == BS_OK) {
    info->stage = BS_STAGE_EVALUATE;
    info->has_block = 0;
    st = bs_authorize(&world, &syms, a, r->limits.max_iterations, &v);
  }
  if (st != BS_OK) {
    if (st == BS_ERR_NOMEM) {
      info->pressure = world.pressure;
      if (syms.exhausted && info->pressure.resource == BS_RESOURCE_NONE) {
        info->pressure.resource = BS_RESOURCE_SYMBOLS;
        info->pressure.capacity = syms.cap;
        info->pressure.required =
            syms.cap == SIZE_MAX ? SIZE_MAX : syms.cap + 1U;
      }
    }
    return st;
  }
  info->stage = BS_STAGE_COMPLETE;
  out->kind = BS_DECISION_DENY;
  if (v.kind == BS_VERDICT_ALLOW && v.has_policy && v.failed_count == 0U) {
    out->kind = BS_DECISION_ALLOW;
  } else if (v.kind == BS_VERDICT_NO_POLICY) {
    out->kind = BS_DECISION_NO_POLICY;
  }
  out->failed_count = v.failed_count;
  out->has_policy = v.has_policy;
  if (v.has_policy) {
    out->policy = v.policy;
  }
  return BS_OK;
}

BS_API bs_decision bs_verify_and_authorize_ex(const bs_request *r,
                                              void *storage, size_t capacity,
                                              bs_diagnostics *diagnostics) {
  bs_arena arena;
  bs_diagnostics info = {0};
  bs_decision result = {0};
  result.status = bs_arena_init(&arena, storage, capacity);
  if (result.status == BS_OK) {
    info.arena_capacity = arena.cap;
    result.status = bs_request_evaluate(r, &arena, &result, &info);
    result.arena_peak = bs_arena_peak(&arena);
    if (result.status == BS_ERR_NOMEM && arena.failed) {
      info.pressure.resource = BS_RESOURCE_ARENA;
      info.pressure.capacity = arena.cap;
      info.pressure.required = arena.failed_end;
    }
  }
  if (diagnostics != NULL)
    *diagnostics = info;
  return result;
}

BS_API bs_decision bs_verify_and_authorize(const bs_request *r, void *storage,
                                           size_t capacity) {
  return bs_verify_and_authorize_ex(r, storage, capacity, NULL);
}
