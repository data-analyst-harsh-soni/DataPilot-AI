from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import sessionmaker

from app.core.auth import AuthenticatedPrincipal
from app.database import engine
from app.models import SchemaMappingProfile


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

CANONICAL_ENTITIES_ORDER: tuple[str, ...] = (
    "categories",
    "customers",
    "products",
    "orders",
    "inventory",
    "product_reviews",
    "order_items",
    "payments",
    "shipments",
    "returns",
)

ENTITY_TIER_RANK: dict[str, int] = {
    "categories": 1,
    "customers": 1,
    "products": 2,
    "orders": 3,
    "inventory": 3,
    "product_reviews": 3,
    "order_items": 4,
    "payments": 4,
    "shipments": 4,
    "returns": 5,
}

AMBIGUOUS_CONFIDENCE_THRESHOLD = 0.55
AMBIGUOUS_MARGIN_THRESHOLD = 0.12
_CAMEL_RE_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_RE_2 = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


class EcomMappingValidationError(ValueError):
    """Raised when mapping profile parameters or column mappings are invalid."""


class EcomMappingNotFoundError(LookupError):
    """Raised when a requested mapping profile does not exist."""


@dataclass(frozen=True)
class FieldSpec:
    name: str
    field_type: str  # string, integer, integer_pos, integer_nonneg, decimal, decimal_nonneg, percent_fraction, rating_1_5, date, datetime, boolean, currency
    required: bool = False
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class ForeignKeySpec:
    local_field: str
    parent_entity: str
    parent_field: str
    required: bool = False


@dataclass(frozen=True)
class EntitySpec:
    entity_type: str
    display_name: str
    tier: int
    primary_key: str
    fields: tuple[FieldSpec, ...]
    foreign_keys: tuple[ForeignKeySpec, ...] = ()
    filename_hints: tuple[str, ...] = ()
    key_signature_fields: tuple[str, ...] = ()


CANONICAL_ENTITY_SPECS: dict[str, EntitySpec] = {
    "categories": EntitySpec(
        entity_type="categories",
        display_name="Categories",
        tier=1,
        primary_key="category_id",
        filename_hints=("category", "categories", "taxonomy"),
        key_signature_fields=("category_id", "category_name"),
        fields=(
            FieldSpec("category_id", "string", required=True, aliases=("category_id", "cat_id", "category_code")),
            FieldSpec("category_name", "string", required=True, aliases=("category_name", "category", "cat_name", "product_category")),
            FieldSpec("parent_category_id", "string", required=False, aliases=("parent_category_id", "parent_cat_id", "parent_id")),
            FieldSpec("department", "string", required=False, aliases=("department", "dept", "division", "vertical")),
            FieldSpec("is_active", "boolean", required=False, aliases=("is_active", "active", "enabled")),
        ),
        foreign_keys=(
            ForeignKeySpec("parent_category_id", "categories", "category_id", required=False),
        ),
    ),
    "customers": EntitySpec(
        entity_type="customers",
        display_name="Customers",
        tier=1,
        primary_key="customer_id",
        filename_hints=("customer", "customers", "buyer", "buyers", "users"),
        key_signature_fields=("customer_id", "customer_email", "customer_name"),
        fields=(
            FieldSpec("customer_id", "string", required=True, aliases=("customer_id", "cust_id", "buyer_id", "account_id", "customer_code")),
            FieldSpec("customer_name", "string", required=False, aliases=("customer_name", "full_name", "buyer_name", "name")),
            FieldSpec("customer_email", "string", required=False, aliases=("customer_email", "email", "email_address", "buyer_email")),
            FieldSpec("customer_age", "integer", required=False, aliases=("customer_age", "age")),
            FieldSpec("gender", "string", required=False, aliases=("gender", "sex")),
            FieldSpec("city", "string", required=False, aliases=("city", "customer_city", "town")),
            FieldSpec("state", "string", required=False, aliases=("state", "province", "customer_state")),
            FieldSpec("region", "string", required=False, aliases=("region", "zone", "territory", "customer_region")),
            FieldSpec("country", "string", required=False, aliases=("country", "country_name", "country_code")),
            FieldSpec("segment", "string", required=False, aliases=("segment", "customer_segment", "tier")),
            FieldSpec("registered_at", "datetime", required=False, aliases=("registered_at", "signup_date", "joined_at", "registration_date")),
            FieldSpec("is_active", "boolean", required=False, aliases=("is_active", "active", "status_active")),
        ),
    ),
    "products": EntitySpec(
        entity_type="products",
        display_name="Products",
        tier=2,
        primary_key="product_id",
        filename_hints=("product", "products", "catalog", "sku", "items_master"),
        key_signature_fields=("product_id", "product_name", "sku", "list_price", "unit_cost"),
        fields=(
            FieldSpec("product_id", "string", required=True, aliases=("product_id", "prod_id", "asin", "item_id")),
            FieldSpec("sku", "string", required=False, aliases=("sku", "product_sku", "seller_sku")),
            FieldSpec("product_name", "string", required=True, aliases=("product_name", "product", "product_title", "title", "item_name")),
            FieldSpec("category_id", "string", required=False, aliases=("category_id", "cat_id", "category_code", "category")),
            FieldSpec("brand", "string", required=False, aliases=("brand", "brand_name", "manufacturer")),
            FieldSpec("unit_cost", "decimal_nonneg", required=False, aliases=("unit_cost", "cost_price", "cost", "cogs_per_unit")),
            FieldSpec("list_price", "decimal_nonneg", required=False, aliases=("list_price", "mrp", "retail_price", "price", "unit_price")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("is_active", "boolean", required=False, aliases=("is_active", "active", "available")),
        ),
        foreign_keys=(
            ForeignKeySpec("category_id", "categories", "category_id", required=False),
        ),
    ),
    "orders": EntitySpec(
        entity_type="orders",
        display_name="Orders",
        tier=3,
        primary_key="order_id",
        filename_hints=("order", "orders", "sales", "transactions"),
        key_signature_fields=("order_id", "customer_id", "order_date", "order_status"),
        fields=(
            FieldSpec("order_id", "string", required=True, aliases=("order_id", "amazon_order_id", "order_no", "order_number", "invoice_id")),
            FieldSpec("customer_id", "string", required=True, aliases=("customer_id", "cust_id", "buyer_id", "account_id")),
            FieldSpec("order_date", "date", required=True, aliases=("order_date", "purchase_date", "sale_date", "date")),
            FieldSpec("order_timestamp", "datetime", required=False, aliases=("order_timestamp", "order_datetime", "ordered_at", "purchase_timestamp")),
            FieldSpec("sales_channel", "string", required=False, aliases=("sales_channel", "channel", "fulfillment_channel", "marketplace")),
            FieldSpec("order_status", "string", required=False, aliases=("order_status", "status", "fulfillment_status")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("subtotal_amount", "decimal_nonneg", required=False, aliases=("subtotal_amount", "subtotal", "gross_sales", "gross_amount", "gross_revenue")),
            FieldSpec("discount_amount", "decimal_nonneg", required=False, aliases=("discount_amount", "discount", "total_discount")),
            FieldSpec("net_revenue", "decimal_nonneg", required=False, aliases=("net_revenue", "net_sales", "revenue", "sales", "sales_amount", "sales_amount_inr")),
            FieldSpec("tax_amount", "decimal_nonneg", required=False, aliases=("tax_amount", "tax", "gst_amount", "vat_amount")),
            FieldSpec("shipping_amount", "decimal_nonneg", required=False, aliases=("shipping_amount", "shipping_fee", "freight_amount")),
            FieldSpec("total_amount", "decimal_nonneg", required=False, aliases=("total_amount", "order_total", "grand_total", "invoice_total")),
            FieldSpec("cost_amount", "decimal_nonneg", required=False, aliases=("cost_amount", "cost_amount_inr", "total_cost", "cogs")),
            FieldSpec("profit_amount", "decimal", required=False, aliases=("profit_amount", "profit_inr", "profit", "net_profit", "margin_amount")),
            FieldSpec("shipping_city", "string", required=False, aliases=("shipping_city", "city", "ship_city")),
            FieldSpec("shipping_state", "string", required=False, aliases=("shipping_state", "state", "ship_state")),
            FieldSpec("shipping_region", "string", required=False, aliases=("shipping_region", "region", "ship_region")),
        ),
        foreign_keys=(
            ForeignKeySpec("customer_id", "customers", "customer_id", required=True),
        ),
    ),
    "inventory": EntitySpec(
        entity_type="inventory",
        display_name="Inventory",
        tier=3,
        primary_key="inventory_id",
        filename_hints=("inventory", "stock", "warehouse"),
        key_signature_fields=("product_id", "stock_on_hand", "warehouse_code"),
        fields=(
            FieldSpec("inventory_id", "string", required=False, aliases=("inventory_id", "stock_id")),
            FieldSpec("product_id", "string", required=True, aliases=("product_id", "prod_id", "sku_id", "asin")),
            FieldSpec("warehouse_code", "string", required=False, aliases=("warehouse_code", "warehouse", "fc_code", "fulfillment_center")),
            FieldSpec("stock_on_hand", "integer_nonneg", required=True, aliases=("stock_on_hand", "stock", "available_qty", "on_hand_qty", "qty_available", "inventory_qty")),
            FieldSpec("reserved_qty", "integer_nonneg", required=False, aliases=("reserved_qty", "reserved", "allocated_qty")),
            FieldSpec("reorder_level", "integer_nonneg", required=False, aliases=("reorder_level", "reorder_point", "safety_stock")),
            FieldSpec("unit_valuation", "decimal_nonneg", required=False, aliases=("unit_valuation", "unit_value", "unit_cost")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("snapshot_at", "datetime", required=False, aliases=("snapshot_at", "as_of", "inventory_date", "updated_at")),
        ),
        foreign_keys=(
            ForeignKeySpec("product_id", "products", "product_id", required=True),
        ),
    ),
    "product_reviews": EntitySpec(
        entity_type="product_reviews",
        display_name="Product Reviews",
        tier=3,
        primary_key="review_id",
        filename_hints=("review", "reviews", "rating", "ratings", "feedback"),
        key_signature_fields=("review_id", "product_id", "rating"),
        fields=(
            FieldSpec("review_id", "string", required=True, aliases=("review_id", "feedback_id")),
            FieldSpec("product_id", "string", required=True, aliases=("product_id", "prod_id", "asin")),
            FieldSpec("customer_id", "string", required=False, aliases=("customer_id", "cust_id", "reviewer_id")),
            FieldSpec("order_id", "string", required=False, aliases=("order_id", "amazon_order_id")),
            FieldSpec("rating", "rating_1_5", required=True, aliases=("rating", "star_rating", "stars", "score")),
            FieldSpec("review_title", "string", required=False, aliases=("review_title", "headline", "title")),
            FieldSpec("review_body", "string", required=False, aliases=("review_body", "review_text", "comment", "comments")),
            FieldSpec("verified_purchase", "boolean", required=False, aliases=("verified_purchase", "is_verified", "verified")),
            FieldSpec("helpful_votes", "integer_nonneg", required=False, aliases=("helpful_votes", "helpful_count", "upvotes")),
            FieldSpec("reviewed_at", "datetime", required=False, aliases=("reviewed_at", "review_date", "created_at")),
        ),
        foreign_keys=(
            ForeignKeySpec("product_id", "products", "product_id", required=True),
            ForeignKeySpec("customer_id", "customers", "customer_id", required=False),
            ForeignKeySpec("order_id", "orders", "order_id", required=False),
        ),
    ),
    "order_items": EntitySpec(
        entity_type="order_items",
        display_name="Order Items",
        tier=4,
        primary_key="order_item_id",
        filename_hints=("order_item", "order_items", "orderline", "line_item", "items"),
        key_signature_fields=("order_id", "product_id", "quantity", "unit_price"),
        fields=(
            FieldSpec("order_item_id", "string", required=False, aliases=("order_item_id", "line_item_id", "order_line_id")),
            FieldSpec("order_id", "string", required=True, aliases=("order_id", "amazon_order_id", "order_no")),
            FieldSpec("product_id", "string", required=True, aliases=("product_id", "prod_id", "asin", "item_id")),
            FieldSpec("line_number", "integer_pos", required=False, aliases=("line_number", "line_no", "item_seq")),
            FieldSpec("quantity", "integer_pos", required=True, aliases=("quantity", "qty", "units", "item_qty")),
            FieldSpec("unit_price", "decimal_nonneg", required=True, aliases=("unit_price", "unit_price_inr", "price_per_unit", "item_price")),
            FieldSpec("discount_pct", "percent_fraction", required=False, aliases=("discount_pct", "discount_percent", "discount_rate")),
            FieldSpec("discount_amount", "decimal_nonneg", required=False, aliases=("discount_amount", "line_discount", "discount")),
            FieldSpec("line_gross_amount", "decimal_nonneg", required=False, aliases=("line_gross_amount", "gross_amount", "line_gross")),
            FieldSpec("line_sales_amount", "decimal_nonneg", required=False, aliases=("line_sales_amount", "line_total", "sales_amount", "sales_amount_inr", "revenue")),
            FieldSpec("line_cost_amount", "decimal_nonneg", required=False, aliases=("line_cost_amount", "cost_amount", "cost_amount_inr", "line_cost")),
            FieldSpec("line_profit_amount", "decimal", required=False, aliases=("line_profit_amount", "profit_amount", "profit_inr", "line_profit")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
        ),
        foreign_keys=(
            ForeignKeySpec("order_id", "orders", "order_id", required=True),
            ForeignKeySpec("product_id", "products", "product_id", required=True),
        ),
    ),
    "payments": EntitySpec(
        entity_type="payments",
        display_name="Payments",
        tier=4,
        primary_key="payment_id",
        filename_hints=("payment", "payments", "settlement", "billing"),
        key_signature_fields=("payment_id", "order_id", "payment_method", "paid_amount"),
        fields=(
            FieldSpec("payment_id", "string", required=True, aliases=("payment_id", "pay_id", "settlement_id")),
            FieldSpec("order_id", "string", required=True, aliases=("order_id", "amazon_order_id", "order_no")),
            FieldSpec("payment_method", "string", required=True, aliases=("payment_method", "payment_mode", "payment_type", "method")),
            FieldSpec("payment_status", "string", required=False, aliases=("payment_status", "pay_status", "status")),
            FieldSpec("paid_amount", "decimal_nonneg", required=True, aliases=("paid_amount", "payment_amount", "payment_value", "amount_paid", "amount")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("transaction_reference", "string", required=False, aliases=("transaction_reference", "transaction_id", "txn_ref", "txn_id", "pg_ref", "utr")),
            FieldSpec("paid_at", "datetime", required=False, aliases=("paid_at", "payment_date", "payment_timestamp")),
        ),
        foreign_keys=(
            ForeignKeySpec("order_id", "orders", "order_id", required=True),
        ),
    ),
    "shipments": EntitySpec(
        entity_type="shipments",
        display_name="Shipments",
        tier=4,
        primary_key="shipment_id",
        filename_hints=("shipment", "shipments", "shipping", "delivery", "dispatch"),
        key_signature_fields=("shipment_id", "order_id", "carrier", "tracking_number"),
        fields=(
            FieldSpec("shipment_id", "string", required=True, aliases=("shipment_id", "ship_id", "dispatch_id")),
            FieldSpec("order_id", "string", required=True, aliases=("order_id", "amazon_order_id", "order_no")),
            FieldSpec("carrier", "string", required=False, aliases=("carrier", "courier", "carrier_name", "logistics_partner")),
            FieldSpec("tracking_number", "string", required=False, aliases=("tracking_number", "tracking_id", "awb", "waybill")),
            FieldSpec("shipment_status", "string", required=False, aliases=("shipment_status", "delivery_status", "status")),
            FieldSpec("warehouse_code", "string", required=False, aliases=("warehouse_code", "origin_warehouse", "fc_code")),
            FieldSpec("shipping_cost", "decimal_nonneg", required=False, aliases=("shipping_cost", "freight_cost", "delivery_charge")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("shipped_at", "datetime", required=False, aliases=("shipped_at", "ship_date", "dispatched_at")),
            FieldSpec("estimated_delivery_at", "datetime", required=False, aliases=("estimated_delivery_at", "eta", "promised_delivery_date")),
            FieldSpec("delivered_at", "datetime", required=False, aliases=("delivered_at", "delivery_date", "actual_delivery_at")),
        ),
        foreign_keys=(
            ForeignKeySpec("order_id", "orders", "order_id", required=True),
        ),
    ),
    "returns": EntitySpec(
        entity_type="returns",
        display_name="Returns",
        tier=5,
        primary_key="return_id",
        filename_hints=("return", "returns", "refund", "refunds", "rma"),
        key_signature_fields=("return_id", "order_id", "refund_amount", "return_reason"),
        fields=(
            FieldSpec("return_id", "string", required=True, aliases=("return_id", "rma_id", "refund_id")),
            FieldSpec("order_id", "string", required=True, aliases=("order_id", "amazon_order_id", "order_no")),
            FieldSpec("order_item_id", "string", required=False, aliases=("order_item_id", "line_item_id")),
            FieldSpec("product_id", "string", required=False, aliases=("product_id", "prod_id", "asin")),
            FieldSpec("return_reason", "string", required=False, aliases=("return_reason", "reason", "refund_reason")),
            FieldSpec("return_status", "string", required=False, aliases=("return_status", "refund_status", "status")),
            FieldSpec("quantity_returned", "integer_pos", required=False, aliases=("quantity_returned", "returned_qty", "qty_returned", "quantity")),
            FieldSpec("refund_amount", "decimal_nonneg", required=True, aliases=("refund_amount", "refunded_amount", "return_amount", "amount")),
            FieldSpec("currency", "currency", required=False, aliases=("currency", "currency_code")),
            FieldSpec("requested_at", "datetime", required=False, aliases=("requested_at", "return_date", "refund_date", "created_at")),
            FieldSpec("resolved_at", "datetime", required=False, aliases=("resolved_at", "refund_processed_at", "closed_at")),
        ),
        foreign_keys=(
            ForeignKeySpec("order_id", "orders", "order_id", required=True),
            ForeignKeySpec("order_item_id", "order_items", "order_item_id", required=False),
            ForeignKeySpec("product_id", "products", "product_id", required=False),
        ),
    ),
}

# Flattened/denormalized Orders CSV companion columns (hydrate_parent_entities=True)
DENORMALIZED_ORDERS_COMPANION_TOKENS: set[str] = {
    "customer_name",
    "customer_email",
    "customer_age",
    "gender",
    "category",
    "category_id",
    "category_name",
    "product",
    "product_id",
    "product_name",
    "sku",
    "quantity",
    "unit_price",
    "unit_price_inr",
    "discount_percent",
    "discount_pct",
    "payment_method",
    "transaction_reference",
}


def normalize_header_token(header: str) -> str:
    """Normalize mixed-case, space, hyphen, BOM, and camelCase headers into snake_case tokens."""
    clean = str(header or "").lstrip("\ufeff").strip()
    clean = _CAMEL_RE_1.sub(r"\1_\2", clean)
    clean = _CAMEL_RE_2.sub(r"\1_\2", clean)
    clean = _NON_ALNUM_RE.sub("_", clean.lower()).strip("_")
    return clean


def compute_header_signature_hash(headers: list[str]) -> str:
    """Compute canonical SHA-256 header signature insensitive to header case/whitespace styling."""
    norm_tokens = [normalize_header_token(h) for h in headers]
    payload = json.dumps(norm_tokens, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _build_alias_lookup(spec: EntitySpec) -> dict[str, str]:
    lookup: dict[str, str] = {}
    for field in spec.fields:
        lookup[normalize_header_token(field.name)] = field.name
        for alias in field.aliases:
            lookup[normalize_header_token(alias)] = field.name
    for field in spec.fields:
        if field.field_type in {"decimal", "decimal_nonneg"}:
            for base in (field.name, *field.aliases):
                tok = normalize_header_token(base)
                for suffix in ("inr", "usd", "eur", "gbp"):
                    candidate = f"{tok}_{suffix}"
                    if candidate not in lookup:
                        lookup[candidate] = field.name
    return lookup


def _score_entity(
    *,
    headers: list[str],
    norm_headers: list[str],
    filename: str,
    spec: EntitySpec,
) -> dict[str, Any]:
    alias_map = _build_alias_lookup(spec)
    mapped_targets: dict[str, str] = {}
    collision_count = 0
    used_targets: dict[str, list[str]] = {}

    for orig_h, tok in zip(headers, norm_headers):
        target = alias_map.get(tok)
        if not target:
            continue
        used_targets.setdefault(target, []).append(orig_h)
        if target not in mapped_targets.values():
            mapped_targets[orig_h] = target
        else:
            collision_count += 1

    matched_fields = set(mapped_targets.values())
    required_fields = {f.name for f in spec.fields if f.required}
    matched_required = required_fields & matched_fields
    missing_required = sorted(required_fields - matched_fields)
    pk_matched = spec.primary_key in matched_fields
    sig_matched = set(spec.key_signature_fields) & matched_fields

    req_ratio = (len(matched_required) / len(required_fields)) if required_fields else 1.0
    sig_ratio = (len(sig_matched) / len(spec.key_signature_fields)) if spec.key_signature_fields else 0.0
    cov_ratio = (len(matched_fields) / max(1, len(norm_headers))) if norm_headers else 0.0

    # Filename hint boost (strictly bounded, never overrides completely mismatched columns)
    fname_toks = set(normalize_header_token(filename.rsplit(".", 1)[0]).split("_"))
    hint_hit = any(h in fname_toks or h in normalize_header_token(filename) for h in spec.filename_hints)
    hint_bonus = 0.14 if hint_hit else 0.0

    # Extra differentiation: distinguish orders vs order_items vs payments vs returns cleanly
    disambig_bonus = 0.0
    if spec.entity_type == "order_items" and "order_item_id" in matched_fields:
        disambig_bonus += 0.15
    if spec.entity_type == "order_items" and "product_id" in matched_fields and "quantity" in matched_fields and "customer_id" not in norm_headers:
        disambig_bonus += 0.12
    if spec.entity_type == "orders" and "customer_id" in matched_fields and "order_item_id" not in norm_headers:
        disambig_bonus += 0.12
    if spec.entity_type == "payments" and "payment_id" in matched_fields:
        disambig_bonus += 0.18
    if spec.entity_type == "returns" and "return_id" in matched_fields:
        disambig_bonus += 0.18
    if spec.entity_type == "shipments" and "shipment_id" in matched_fields:
        disambig_bonus += 0.18
    if spec.entity_type == "inventory" and "stock_on_hand" in matched_fields:
        disambig_bonus += 0.18
    if spec.entity_type == "product_reviews" and "review_id" in matched_fields:
        disambig_bonus += 0.18
    if spec.entity_type == "products" and "product_id" in matched_fields and "order_id" not in norm_headers:
        disambig_bonus += 0.16
    if spec.entity_type == "customers" and "customer_id" in matched_fields and "order_id" not in norm_headers:
        disambig_bonus += 0.18
    if spec.entity_type == "categories" and "category_id" in matched_fields and "order_id" not in norm_headers and "product_id" not in norm_headers:
        disambig_bonus += 0.18

    raw_score = (
        0.38 * req_ratio
        + 0.28 * sig_ratio
        + 0.14 * min(1.0, cov_ratio * 1.4)
        + (0.10 if pk_matched else 0.0)
        + hint_bonus
        + disambig_bonus
        - (0.04 * collision_count)
    )
    confidence = round(max(0.0, min(1.0, raw_score)), 4)

    return {
        "entity_type": spec.entity_type,
        "display_name": spec.display_name,
        "confidence": confidence,
        "matched_fields": sorted(matched_fields),
        "matched_required_fields": sorted(matched_required),
        "missing_required_fields": missing_required,
        "suggested_mapping": mapped_targets,
        "collisions": {k: v for k, v in used_targets.items() if len(v) > 1},
        "filename_hint_matched": hint_hit,
    }


def _detect_denormalized_orders(norm_headers: list[str]) -> bool:
    hset = set(norm_headers)
    has_order_keys = ("order_id" in hset or "amazon_order_id" in hset) and (
        "customer_id" in hset or "customer_name" in hset
    )
    companion_hits = len(hset & DENORMALIZED_ORDERS_COMPANION_TOKENS)
    return bool(has_order_keys and companion_hits >= 2 and "order_item_id" not in hset)


def build_column_mapping_plan(
    *,
    headers: list[str],
    filename: str = "",
    forced_entity_type: str | None = None,
    mapping_overrides: dict[str, str | None] | None = None,
    profile_mapping: dict[str, Any] | None = None,
    hydrate_parent_entities: bool = False,
) -> dict[str, Any]:
    """Detect candidate entity types, compute source-to-canonical mapping, and flag ambiguities."""
    clean_headers = [str(h or "").lstrip("\ufeff").strip() for h in headers]
    norm_headers = [normalize_header_token(h) for h in clean_headers]
    sig_hash = compute_header_signature_hash(clean_headers)

    # Check duplicate raw/normalized header names
    header_duplicates: list[str] = []
    seen_norm: dict[str, str] = {}
    for orig, tok in zip(clean_headers, norm_headers):
        if re.search(r"__dup\d+$", orig) or tok in seen_norm:
            if orig not in header_duplicates:
                header_duplicates.append(orig)
        seen_norm[tok] = orig

    scored = [
        _score_entity(headers=clean_headers, norm_headers=norm_headers, filename=filename, spec=CANONICAL_ENTITY_SPECS[et])
        for et in CANONICAL_ENTITIES_ORDER
    ]
    scored.sort(key=lambda item: (-item["confidence"], len(item["missing_required_fields"])))
    top1 = scored[0]
    top2 = scored[1]

    denormalized_orders = _detect_denormalized_orders(norm_headers)

    selected_entity = top1["entity_type"]
    detection_confidence = top1["confidence"]
    if forced_entity_type:
        ft = forced_entity_type.strip().lower()
        if ft not in CANONICAL_ENTITY_SPECS and ft != "unknown":
            raise EcomMappingValidationError(f"Unsupported entity_type '{forced_entity_type}'.")
        selected_entity = ft
        if ft == "unknown":
            detection_confidence = 0.0
        else:
            match = next((c for c in scored if c["entity_type"] == ft), None)
            if match:
                detection_confidence = match["confidence"]
    elif profile_mapping and isinstance(profile_mapping.get("entity_type"), str):
        pt = profile_mapping["entity_type"].strip().lower()
        if pt in CANONICAL_ENTITY_SPECS:
            selected_entity = pt
            detection_confidence = max(detection_confidence, 0.95)

    ambiguity_reasons: list[str] = []
    if not forced_entity_type and not (profile_mapping and profile_mapping.get("entity_type")):
        if top1["confidence"] < AMBIGUOUS_CONFIDENCE_THRESHOLD:
            selected_entity = "unknown" if top1["confidence"] < 0.35 else top1["entity_type"]
            ambiguity_reasons.append(
                f"Low entity detection confidence ({top1['confidence']:.2f} < {AMBIGUOUS_CONFIDENCE_THRESHOLD:.2f})."
            )
        elif (top1["confidence"] - top2["confidence"]) < AMBIGUOUS_MARGIN_THRESHOLD and top1["confidence"] < 0.90:
            ambiguity_reasons.append(
                f"Close match between '{top1['entity_type']}' ({top1['confidence']:.2f}) "
                f"and '{top2['entity_type']}' ({top2['confidence']:.2f})."
            )

    # Resolve source -> canonical mapping
    alias_lookup = _build_alias_lookup(CANONICAL_ENTITY_SPECS[selected_entity]) if selected_entity in CANONICAL_ENTITY_SPECS else {}
    valid_targets = (
        {f.name for f in CANONICAL_ENTITY_SPECS[selected_entity].fields}
        if selected_entity in CANONICAL_ENTITY_SPECS
        else set()
    )

    profile_col_map = dict(profile_mapping.get("column_mappings") or {}) if profile_mapping else {}
    overrides = dict(mapping_overrides or {})

    column_mapping: dict[str, str] = {}
    unknown_columns: list[str] = []
    target_sources: dict[str, list[str]] = {}
    companion_hydrated_columns: list[str] = []

    for orig, tok in zip(clean_headers, norm_headers):
        if orig in overrides:
            chosen = overrides[orig]
            if chosen is None or str(chosen).strip() in ("", "__extra__", "ignore"):
                unknown_columns.append(orig)
                continue
            clean_target = str(chosen).strip()
            if selected_entity in CANONICAL_ENTITY_SPECS and clean_target not in valid_targets:
                raise EcomMappingValidationError(
                    f"Target field '{clean_target}' is not valid for entity '{selected_entity}'."
                )
            column_mapping[orig] = clean_target
            target_sources.setdefault(clean_target, []).append(orig)
            continue

        if orig in profile_col_map:
            chosen = profile_col_map[orig]
            if chosen and chosen in valid_targets:
                column_mapping[orig] = chosen
                target_sources.setdefault(chosen, []).append(orig)
                continue

        auto_target = alias_lookup.get(tok)
        if auto_target:
            column_mapping[orig] = auto_target
            target_sources.setdefault(auto_target, []).append(orig)
        else:
            if selected_entity == "orders" and hydrate_parent_entities and tok in DENORMALIZED_ORDERS_COMPANION_TOKENS:
                companion_hydrated_columns.append(orig)
            else:
                unknown_columns.append(orig)

    # Detect canonical target collisions (multiple CSV columns mapped to one target)
    collisions = {tgt: cols for tgt, cols in target_sources.items() if len(cols) > 1}
    if collisions:
        ambiguity_reasons.append(
            f"Multiple source columns mapped to the same canonical field(s): {', '.join(sorted(collisions))}."
        )

    if header_duplicates:
        ambiguity_reasons.append(f"Duplicate/conflicting source column headers: {', '.join(header_duplicates)}.")

    missing_required: list[str] = []
    if selected_entity in CANONICAL_ENTITY_SPECS:
        spec = CANONICAL_ENTITY_SPECS[selected_entity]
        mapped_target_set = set(column_mapping.values())
        missing_required = sorted(f.name for f in spec.fields if f.required and f.name not in mapped_target_set)
        if missing_required and not (
            selected_entity == "orders"
            and hydrate_parent_entities
            and missing_required == ["customer_id"]
            and "customer_name" in norm_headers
        ):
            ambiguity_reasons.append(
                f"Missing required canonical column(s) for '{selected_entity}': {', '.join(missing_required)}."
            )
    else:
        ambiguity_reasons.append("Unable to automatically determine canonical entity type; select entity and mapping.")

    if (
        selected_entity == "orders"
        and denormalized_orders
        and not hydrate_parent_entities
        and not forced_entity_type
        and not (profile_mapping and profile_mapping.get("entity_type"))
    ):
        ambiguity_reasons.append(
            "Flattened sales CSV contains customer/product/payment columns alongside order fields. "
            "Confirm mapping or enable hydrate_parent_entities=true."
        )

    requires_confirmation = bool(ambiguity_reasons) or selected_entity == "unknown"

    return {
        "entity_type": selected_entity,
        "detection_confidence": detection_confidence,
        "header_signature_hash": sig_hash,
        "headers": clean_headers,
        "normalized_headers": dict(zip(clean_headers, norm_headers)),
        "column_mapping": column_mapping,
        "unknown_columns": unknown_columns,
        "companion_hydrated_columns": companion_hydrated_columns,
        "denormalized_orders_detected": denormalized_orders,
        "missing_required_fields": missing_required,
        "collisions": collisions,
        "ambiguity_reasons": ambiguity_reasons,
        "requires_confirmation": requires_confirmation,
        "candidates": scored[:4],
    }


def serialize_mapping_profile(profile: SchemaMappingProfile) -> dict[str, Any]:
    return {
        "profile_id": profile.profile_id,
        "profile_name": profile.profile_name,
        "entity_type": profile.entity_type,
        "header_signature_hash": profile.header_signature_hash,
        "column_mappings": dict(profile.column_mappings or {}),
        "transform_rules": dict(profile.transform_rules or {}),
        "hydrate_parent_entities": bool(profile.hydrate_parent_entities),
        "is_active": bool(profile.is_active),
        "created_by_user_id": profile.created_by_user_id,
        "created_at": profile.created_at.isoformat() if profile.created_at else None,
        "updated_at": profile.updated_at.isoformat() if profile.updated_at else None,
    }


def list_mapping_profiles(*, entity_type: str | None = None, active_only: bool = True) -> dict[str, Any]:
    db = SessionLocal()
    try:
        q = db.query(SchemaMappingProfile)
        if active_only:
            q = q.filter(SchemaMappingProfile.is_active.is_(True))
        if entity_type:
            et = entity_type.strip().lower()
            if et not in CANONICAL_ENTITY_SPECS:
                raise EcomMappingValidationError(f"Unsupported entity_type '{entity_type}'.")
            q = q.filter(SchemaMappingProfile.entity_type == et)
        rows = q.order_by(SchemaMappingProfile.updated_at.desc()).all()
        return {"items": [serialize_mapping_profile(r) for r in rows]}
    finally:
        db.close()


def create_or_update_mapping_profile(
    *,
    profile_name: str,
    entity_type: str,
    column_mappings: dict[str, str | None],
    headers: list[str] | None = None,
    transform_rules: dict[str, Any] | None = None,
    hydrate_parent_entities: bool = False,
    principal: AuthenticatedPrincipal | None = None,
    db=None,
) -> dict[str, Any]:
    clean_name = (profile_name or "").strip()
    if not clean_name or len(clean_name) > 120:
        raise EcomMappingValidationError("profile_name must be 1..120 characters.")
    et = (entity_type or "").strip().lower()
    if et not in CANONICAL_ENTITY_SPECS:
        raise EcomMappingValidationError(f"Unsupported entity_type '{entity_type}'.")
    if not isinstance(column_mappings, dict) or not column_mappings:
        raise EcomMappingValidationError("column_mappings must be a non-empty object.")

    valid_fields = {f.name for f in CANONICAL_ENTITY_SPECS[et].fields}
    sanitized_map: dict[str, str] = {}
    for src, tgt in column_mappings.items():
        s_clean = str(src or "").strip()
        if not s_clean:
            continue
        if tgt is None or str(tgt).strip() in ("", "__extra__", "ignore"):
            continue
        t_clean = str(tgt).strip()
        if t_clean not in valid_fields:
            raise EcomMappingValidationError(f"Field '{t_clean}' is not valid for entity '{et}'.")
        sanitized_map[s_clean] = t_clean

    sig_hash = compute_header_signature_hash(headers) if headers else None
    uid = principal.user_id if (principal and isinstance(principal.user_id, int)) else None

    owns_session = db is None
    sess = SessionLocal() if owns_session else db
    try:
        existing = sess.query(SchemaMappingProfile).filter(SchemaMappingProfile.profile_name == clean_name).first()
        now = datetime.now(timezone.utc)
        if existing is not None:
            existing.entity_type = et
            if sig_hash is not None:
                existing.header_signature_hash = sig_hash
            existing.column_mappings = sanitized_map
            existing.transform_rules = dict(transform_rules or {})
            existing.hydrate_parent_entities = bool(hydrate_parent_entities)
            existing.is_active = True
            existing.updated_at = now
            if owns_session:
                sess.commit()
                sess.refresh(existing)
            else:
                sess.flush()
            return serialize_mapping_profile(existing)

        row = SchemaMappingProfile(
            profile_id=f"map-{uuid4().hex[:16]}",
            profile_name=clean_name,
            entity_type=et,
            header_signature_hash=sig_hash,
            column_mappings=sanitized_map,
            transform_rules=dict(transform_rules or {}),
            hydrate_parent_entities=bool(hydrate_parent_entities),
            is_active=True,
            created_by_user_id=uid,
            created_at=now,
            updated_at=now,
        )
        sess.add(row)
        if owns_session:
            sess.commit()
            sess.refresh(row)
        else:
            sess.flush()
        return serialize_mapping_profile(row)
    finally:
        if owns_session:
            sess.close()


def get_mapping_profile(profile_id: str) -> dict[str, Any]:
    db = SessionLocal()
    try:
        row = db.query(SchemaMappingProfile).filter(SchemaMappingProfile.profile_id == profile_id).first()
        if row is None or not row.is_active:
            raise EcomMappingNotFoundError(f"Mapping profile '{profile_id}' not found.")
        return serialize_mapping_profile(row)
    finally:
        db.close()


def delete_mapping_profile(profile_id: str) -> dict[str, Any]:
    db = SessionLocal()
    try:
        row = db.query(SchemaMappingProfile).filter(SchemaMappingProfile.profile_id == profile_id).first()
        if row is None or not row.is_active:
            raise EcomMappingNotFoundError(f"Mapping profile '{profile_id}' not found.")
        row.is_active = False
        row.updated_at = datetime.now(timezone.utc)
        db.commit()
        return {"deleted": True, "profile_id": profile_id}
    finally:
        db.close()


def get_canonical_entities_catalog() -> dict[str, Any]:
    """Return canonical entity schemas, required/optional fields, FKs, and aliases for UI mapping."""
    items = []
    for et in CANONICAL_ENTITIES_ORDER:
        spec = CANONICAL_ENTITY_SPECS[et]
        items.append(
            {
                "entity_type": spec.entity_type,
                "display_name": spec.display_name,
                "tier": spec.tier,
                "primary_key": spec.primary_key,
                "fields": [
                    {
                        "name": f.name,
                        "field_type": f.field_type,
                        "required": f.required,
                        "aliases": list(f.aliases),
                    }
                    for f in spec.fields
                ],
                "foreign_keys": [
                    {
                        "local_field": fk.local_field,
                        "parent_entity": fk.parent_entity,
                        "parent_field": fk.parent_field,
                        "required": fk.required,
                    }
                    for fk in spec.foreign_keys
                ],
            }
        )
    return {"entities": items}
