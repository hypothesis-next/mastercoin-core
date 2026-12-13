//! Zero-dependency MetaDEx orderbook parser and 128-bit integer swap quote engine
//! (`REVIVAL-ROADMAP.md` Phase 5 Step 12a).
//!
//! Parses `omni_getorderbook` JSON responses from `mastercoin-proxy` (honoring per-order
//! `"propertyidforsaleisdivisible"` / `"propertyiddesiredisdivisible"` flags) and simulates
//! exact 128-bit cross-matching against resting counter-orders matching `src/omnicore/mdex.cpp`.

/// Maximum valid Omni token quantity (`MAX_INT_8_BYTES = i64::MAX`).
pub const MAX_OMNI_AMOUNT: u64 = i64::MAX as u64;

/// Return `true` iff `property_id` belongs to the Omni Test ecosystem (`#2` or `>= 2^31`).
pub fn is_test_ecosystem(property_id: u32) -> bool {
    property_id == 2 || property_id >= 2_147_483_648
}

/// One resting order on the on-chain MetaDEx orderbook.
/// Maker is selling `amount_remaining` (of `maker_property_for_sale`) and asking for
/// `amount_to_fill` (of `maker_property_desired`) pro-rata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderbookEntry {
    pub seller: String,
    pub txid: String,
    /// Remaining base-units (willets or indivisible units) the resting maker has for sale.
    pub amount_remaining: u64,
    /// Remaining base-units the resting maker desires in exchange.
    pub amount_to_fill: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapQuote {
    pub property_for_sale: u32,
    pub amount_for_sale: u64,
    pub property_desired: u32,
    pub min_amount_desired: u64,
    /// Immediate fill in `property_desired` base-units against current resting book.
    pub estimated_fill_desired: u64,
    /// Amount of `property_for_sale` consumed immediately by matching resting orders.
    pub immediate_spent_for_sale: u64,
    /// Unfilled `property_for_sale` that will rest as a non-custodial limit order on MetaDEx.
    pub resting_remainder_for_sale: u64,
    /// Price impact in basis points vs top-of-book best ask (0 if <=1 level or no fill).
    pub price_impact_bps: u64,
    /// Number of resting maker orders crossed.
    pub matched_orders: usize,
    /// Total resting liquidity available on the counter-book (in `property_desired` base-units).
    pub book_available_desired: u64,
}

/// Simulate a Type 25 `MetaDexTrade` selling `amount_for_sale` of `property_for_sale`
/// for at least `min_amount_desired` of `property_desired`, against `counter_orders`
/// (which come from `omni_getorderbook(property_desired, property_for_sale)` — i.e. makers
/// selling `property_desired` and desiring `property_for_sale`).
pub fn simulate_metadex_swap(
    property_for_sale: u32,
    amount_for_sale: u64,
    property_desired: u32,
    min_amount_desired: u64,
    counter_orders: &[OrderbookEntry],
    divisible_sale: bool,
    divisible_desired: bool,
) -> Result<SwapQuote, String> {
    let _ = (divisible_sale, divisible_desired);
    if property_for_sale == 0 || property_desired == 0 || property_for_sale == property_desired {
        return Err(
            "property_for_sale and property_desired must be distinct non-zero IDs".to_string(),
        );
    }
    if is_test_ecosystem(property_for_sale) != is_test_ecosystem(property_desired) {
        return Err(
            "cross-ecosystem MetaDEx trades between main and test ecosystems are invalid"
                .to_string(),
        );
    }
    if amount_for_sale == 0 || min_amount_desired == 0 {
        return Err("amount_for_sale and min_amount_desired must be > 0".to_string());
    }
    if amount_for_sale > MAX_OMNI_AMOUNT || min_amount_desired > MAX_OMNI_AMOUNT {
        return Err("amount exceeds Omni MAX_INT_8_BYTES (i64::MAX)".to_string());
    }

    // Filter valid positive orders within MAX_OMNI_AMOUNT and sort by best price for taker:
    // Maker asks `amount_to_fill` (of taker's sale asset) per `amount_remaining` (of taker's desired asset).
    // Lowest ratio `amount_to_fill / amount_remaining` first => a.to_fill * b.rem < b.to_fill * a.rem.
    let mut book: Vec<OrderbookEntry> = counter_orders
        .iter()
        .filter(|o| {
            o.amount_remaining > 0
                && o.amount_to_fill > 0
                && o.amount_remaining <= MAX_OMNI_AMOUNT
                && o.amount_to_fill <= MAX_OMNI_AMOUNT
        })
        .cloned()
        .collect();

    book.sort_by(|a, b| {
        let lhs = (a.amount_to_fill as u128) * (b.amount_remaining as u128);
        let rhs = (b.amount_to_fill as u128) * (a.amount_remaining as u128);
        lhs.cmp(&rhs)
    });

    let book_available_desired: u64 = book
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.amount_remaining));

    let best_ask_pair = book
        .first()
        .map(|o| (o.amount_to_fill as u128, o.amount_remaining as u128));

    let mut rem_sale = amount_for_sale;
    let mut got_desired = 0u64;
    let mut spent_sale = 0u64;
    let mut matched_orders = 0usize;

    for ask in &book {
        if rem_sale == 0 {
            break;
        }
        // Nominal price cross check in u128:
        // Maker ask price = ask.amount_to_fill / ask.amount_remaining
        // Taker max limit price = amount_for_sale / min_amount_desired
        // Crosses iff ask.amount_to_fill * min_amount_desired <= amount_for_sale * ask.amount_remaining
        let lhs = (ask.amount_to_fill as u128) * (min_amount_desired as u128);
        let rhs = (amount_for_sale as u128) * (ask.amount_remaining as u128);
        if lhs > rhs {
            break;
        }

        if rem_sale >= ask.amount_to_fill {
            // Taker consumes entire resting level at maker's exact price
            rem_sale -= ask.amount_to_fill;
            spent_sale = spent_sale.saturating_add(ask.amount_to_fill);
            got_desired = got_desired.saturating_add(ask.amount_remaining);
            matched_orders += 1;
        } else {
            // Partial fill matching src/omnicore/mdex.cpp (x_Trade):
            // 1. Buyer receives floor(rem_sale * ask.amount_remaining / ask.amount_to_fill).
            let partial_desired = ((rem_sale as u128) * (ask.amount_remaining as u128))
                / (ask.amount_to_fill as u128);
            if partial_desired == 0 {
                // e.g. indivisible resting order larger than rem_sale; smaller orders behind it may still fill
                continue;
            }
            // 2. Buyer pays ceil(partial_desired * ask.amount_to_fill / ask.amount_remaining) <= rem_sale.
            let would_pay_u128 = (partial_desired * (ask.amount_to_fill as u128))
                .div_ceil(ask.amount_remaining as u128);
            if would_pay_u128 == 0 || would_pay_u128 > (rem_sale as u128) {
                continue;
            }
            // 3. Post-rounding effective price check (mdex.cpp:233-240):
            //    effective_price = would_pay / partial_desired <= amount_for_sale / min_amount_desired
            let eff_lhs = would_pay_u128 * (min_amount_desired as u128);
            let eff_rhs = (amount_for_sale as u128) * partial_desired;
            if eff_lhs > eff_rhs {
                continue;
            }

            let would_pay = would_pay_u128 as u64;
            rem_sale -= would_pay;
            spent_sale = spent_sale.saturating_add(would_pay);
            got_desired = got_desired.saturating_add(partial_desired as u64);
            matched_orders += 1;
        }
    }

    // Overflow-safe price impact in bps vs top-of-book ask (safe across all inputs <= i64::MAX):
    // avg_cost = spent_sale / got_desired; best_cost = best_to_fill / best_rem
    // impact_bps = floor(((spent_sale * best_rem) - (best_to_fill * got_desired)) * 10000 / (best_to_fill * got_desired))
    let price_impact_bps = match best_ask_pair {
        Some((best_fill, best_rem)) if got_desired > 0 && best_fill > 0 && best_rem > 0 => {
            let actual = (spent_sale as u128) * best_rem;
            let ideal = best_fill * (got_desired as u128);
            if actual > ideal && ideal > 0 {
                let diff = actual - ideal;
                let q = diff / ideal;
                let r = diff % ideal;
                let frac_bps = match r.checked_mul(10_000u128) {
                    Some(prod) => prod / ideal,
                    None => ((r >> 14) * 10_000u128) / (ideal >> 14).max(1),
                };
                let total_bps = q.saturating_mul(10_000u128).saturating_add(frac_bps);
                u64::try_from(total_bps).unwrap_or(u64::MAX)
            } else {
                0
            }
        }
        _ => 0,
    };

    Ok(SwapQuote {
        property_for_sale,
        amount_for_sale,
        property_desired,
        min_amount_desired,
        estimated_fill_desired: got_desired,
        immediate_spent_for_sale: spent_sale,
        resting_remainder_for_sale: rem_sale,
        price_impact_bps,
        matched_orders,
        book_available_desired,
    })
}

/// Parse an Omni decimal or integer token string into base-units.
/// If `divisible` is true (or string contains `'.'`), parses with 8 decimal places.
pub fn parse_omni_amount_str(s: &str, divisible: bool) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((whole, frac)) = trimmed.split_once('.') {
        if whole.is_empty()
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || frac.len() > 8
            || !frac.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let w = whole.parse::<u64>().ok()?;
        let padded = format!("{:0<8}", frac);
        let f = padded.parse::<u64>().ok()?;
        w.checked_mul(100_000_000)?.checked_add(f)
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v = trimmed.parse::<u64>().ok()?;
        if divisible {
            v.checked_mul(100_000_000)
        } else {
            Some(v)
        }
    }
}

/// Zero-dependency parser for `omni_getorderbook` JSON result array.
/// Reads per-order `"propertyidforsaleisdivisible"` and `"propertyiddesiredisdivisible"` booleans
/// emitted by `omnicored`, falling back to `default_sale_divisible` / `default_desired_divisible`
/// only when those fields are omitted.
pub fn parse_orderbook_json(
    rpc_body: &str,
    default_sale_divisible: bool,
    default_desired_divisible: bool,
) -> Vec<OrderbookEntry> {
    let Some(res_idx) = rpc_body.find("\"result\"") else {
        return Vec::new();
    };
    let after_key = &rpc_body[res_idx + "\"result\"".len()..];
    let Some(colon_idx) = after_key.find(':') else {
        return Vec::new();
    };
    let val_start = after_key[colon_idx + 1..].trim_start();
    // Ensure `"result"` directly holds an array `[...]`, not `null` followed by `"error":"...[x]..."`.
    if !val_start.starts_with('[') {
        return Vec::new();
    }
    let arr = val_start;

    let mut entries = Vec::new();
    let mut depth = 0i32;
    let mut obj_start: Option<usize> = None;
    let mut in_str = false;
    let mut escape = false;

    for (i, ch) in arr.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(st) = obj_start.take() {
                        if let Some(entry) = parse_single_order_obj(
                            &arr[st..=i],
                            default_sale_divisible,
                            default_desired_divisible,
                        ) {
                            entries.push(entry);
                        }
                    }
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    entries
}

fn parse_single_order_obj(
    obj: &str,
    default_sale_divisible: bool,
    default_desired_divisible: bool,
) -> Option<OrderbookEntry> {
    let maker_sale_divisible =
        extract_bool_field(obj, "propertyidforsaleisdivisible").unwrap_or(default_sale_divisible);
    let maker_desired_divisible = extract_bool_field(obj, "propertyiddesiredisdivisible")
        .unwrap_or(default_desired_divisible);

    let seller = extract_str_field(obj, "address").unwrap_or_default();
    let txid = extract_str_field(obj, "txid").unwrap_or_default();
    let rem_str = extract_str_field(obj, "amountremaining")?;
    let amount_remaining = parse_omni_amount_str(&rem_str, maker_sale_divisible)?;

    let amount_to_fill = if let Some(tf_str) = extract_str_field(obj, "amounttofill") {
        parse_omni_amount_str(&tf_str, maker_desired_divisible)?
    } else {
        let orig_sale =
            parse_omni_amount_str(&extract_str_field(obj, "amountforsale")?, maker_sale_divisible)?;
        let orig_des = parse_omni_amount_str(
            &extract_str_field(obj, "amountdesired")?,
            maker_desired_divisible,
        )?;
        if orig_sale == 0 {
            return None;
        }
        u64::try_from(((orig_des as u128) * (amount_remaining as u128)).div_ceil(orig_sale as u128))
            .ok()?
    };

    Some(OrderbookEntry {
        seller,
        txid,
        amount_remaining,
        amount_to_fill,
    })
}

fn extract_str_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    let val = val.strip_prefix('"')?;
    let end = val.find('"')?;
    Some(val[..end].to_string())
}

fn extract_bool_field(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}
