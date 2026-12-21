BS_API int bs_decision_allows(bs_decision decision) {
  return decision.status == BS_OK && decision.kind == BS_DECISION_ALLOW;
}

BS_API size_t bs_pressure_shortfall(bs_pressure pressure) {
  if (pressure.resource == BS_RESOURCE_NONE ||
      pressure.required <= pressure.capacity) {
    return 0U;
  }
  return pressure.required - pressure.capacity;
}

BS_API const char *bs_strstage(bs_stage value) {
  switch (value) {
  case BS_STAGE_INPUT:
    return "input";
  case BS_STAGE_PARSE:
    return "parse";
  case BS_STAGE_VERIFY:
    return "verify";
  case BS_STAGE_REVOCATION:
    return "revocation";
  case BS_STAGE_TABLES:
    return "tables";
  case BS_STAGE_POOLS:
    return "pools";
  case BS_STAGE_FACTS:
    return "facts";
  case BS_STAGE_LOGIC:
    return "logic";
  case BS_STAGE_CONTEXT:
    return "context";
  case BS_STAGE_POLICY:
    return "policy";
  case BS_STAGE_EVALUATE:
    return "evaluate";
  case BS_STAGE_COMPLETE:
    return "complete";
  }
  return "unknown";
}

BS_API const char *bs_strresource(bs_resource value) {
  switch (value) {
  case BS_RESOURCE_NONE:
    return "none";
  case BS_RESOURCE_ARENA:
    return "arena";
  case BS_RESOURCE_TERMS:
    return "terms";
  case BS_RESOURCE_OPS:
    return "ops";
  case BS_RESOURCE_EXPRS:
    return "exprs";
  case BS_RESOURCE_PREDS:
    return "preds";
  case BS_RESOURCE_PARAMS:
    return "params";
  case BS_RESOURCE_FACTS:
    return "facts";
  case BS_RESOURCE_RULES:
    return "rules";
  case BS_RESOURCE_CHECKS:
    return "checks";
  case BS_RESOURCE_POLICIES:
    return "policies";
  case BS_RESOURCE_SYMBOLS:
    return "symbols";
  }
  return "unknown";
}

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
#ifdef BISCUIT_WITH_P384
  return n >= 8U && n <= BS_EC_MAX_DER;
#else
  return n == BS_ED25519_SIG_LEN;
#endif
}

static bs_status bs_request_chain(const bs_request *r, bs_arena *a,
                                  bs_token *token, bs_diagnostics *info) {
  bs_status st;
  if (r == NULL || r->token.p == NULL || r->root.key.p == NULL) {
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
  st = bs_parse_limited(a, r->token, token, r->algorithms,
                        r->external_algorithms, r->max_blocks, r->root.alg);
  if (st != BS_OK) {
    return st;
  }
  info->stage = BS_STAGE_VERIFY;
  return bs_verify_chain(token, r->root);
}

BS_API bs_status bs_verified_revocation_id(const bs_request *r, size_t block,
                                           void *storage, size_t capacity,
                                           bs_revocation_id *out) {
  bs_arena arena;
  bs_diagnostics info = {0};
  bs_token token;
  bs_span id;
  bs_status st;
  if (out == NULL) {
    return BS_ERR_ARGUMENT;
  }
  memset(out, 0, sizeof *out);
  st = bs_arena_init(&arena, storage, capacity);
  if (st != BS_OK) {
    return st;
  }
  st = bs_request_chain(r, &arena, &token, &info);
  if (st != BS_OK) {
    return st;
  }
  if (block >= token.block_count) {
    return BS_ERR_ARGUMENT;
  }
  id = bs_token_revocation_id(&token, block);
  if (!id.p || !bs_record_size(id.n) || id.n > sizeof out->bytes) {
    return BS_ERR_MALFORMED;
  }
  memcpy(out->bytes, id.p, id.n);
  out->length = id.n;
  return BS_OK;
}

static bs_status bs_context_value(bs_symtab *syms, const bs_value *value,
                                  bs_term *out) {
  out->kind = value->kind;
  switch (value->kind) {
  case BS_T_STRING:
  case BS_T_BYTES:
    if (value->as.data.n != 0U && !value->as.data.p) {
      return BS_ERR_ARGUMENT;
    }
    if (value->kind == BS_T_STRING) {
      return bs_symtab_intern(syms, value->as.data, &out->as.sym);
    }
    out->as.bytes = value->as.data;
    break;
  case BS_T_BOOL:
    if (value->as.boolean != 0 && value->as.boolean != 1) {
      return BS_ERR_ARGUMENT;
    }
    out->as.boolean = value->as.boolean;
    break;
  case BS_T_INTEGER:
    out->as.integer = value->as.integer;
    break;
  case BS_T_DATE:
    out->as.date = value->as.date;
    break;
  case BS_T_NULL:
    break;
  default:
    return BS_ERR_ARGUMENT;
  }
  return BS_OK;
}

static bs_status bs_request_context(const bs_request *r, bs_world *w,
                                    bs_symtab *syms) {
  size_t i;
  for (i = 0; i < r->context_count; i++) {
    const bs_context_fact *c = &r->context[i];
    bs_fact fact = {0};
    size_t j;
    bs_status st;
    if (!c->name.p || !c->name.n || (c->count && !c->values)) {
      return BS_ERR_ARGUMENT;
    }
    if (w->fact_count >= w->fact_cap) {
      bs_pool_full(w, BS_RESOURCE_FACTS, w->fact_cap, w->fact_count, 1U);
      return BS_ERR_NOMEM;
    }
    st = bs_symtab_intern(syms, c->name, &fact.pred.name);
    if (st != BS_OK) {
      return st;
    }
    st = bs_pool_reserve_terms(w, c->count, &fact.pred.at);
    if (st != BS_OK) {
      return st;
    }
    fact.pred.count = (uint32_t)c->count;
    for (j = 0; j < c->count; ++j) {
      st = bs_context_value(syms, &c->values[j], &w->terms[fact.pred.at + j]);
      if (st != BS_OK) {
        return st;
      }
    }
    fact.origin = BS_ORIGIN_AUTHORIZER;
    w->facts[w->fact_count++] = fact;
  }
  return BS_OK;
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
  if (r == NULL || r->authorizer.p == NULL ||
      (r->revoked_count > 0U && r->revoked == NULL) ||
      (r->context_count > 0U && r->context == NULL) ||
      (r->function_count > 0U && r->functions == NULL)) {
    return BS_ERR_ARGUMENT;
  }
  st = bs_request_chain(r, a, &token, info);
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
#ifdef BISCUIT_WITH_P384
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
  if (st == BS_OK && r->context_count) {
    info->stage = BS_STAGE_CONTEXT;
    info->has_block = 0;
    st = bs_request_context(r, &world, &syms);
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
  if (diagnostics != NULL) {
    *diagnostics = info;
  }
  return result;
}

BS_API bs_decision bs_verify_and_authorize(const bs_request *r, void *storage,
                                           size_t capacity) {
  return bs_verify_and_authorize_ex(r, storage, capacity, NULL);
}
