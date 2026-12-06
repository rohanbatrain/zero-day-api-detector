"""Demo target API used by the reference deployment and load tests.

A small, harmless e-commerce-style API whose traffic the detector observes in
shadow mode. It has no security controls of its own — that is the point.

Run:
    uvicorn deploy.demo_api.app:app --host 0.0.0.0 --port 9000
"""

from __future__ import annotations

import uuid

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="Demo E-Commerce API", version="1.0.0")

PRODUCTS = {str(1000 + index): {"id": str(1000 + index), "name": name, "price": 10.0 + index}
            for index, name in enumerate(("laptop", "headphones", "keyboard", "monitor", "mouse"))}


class OrderRequest(BaseModel):
    product_id: str
    quantity: int = 1
    shipping_address: str = ""
    payment_method: str = "card"
    customer_email: str = ""


@app.middleware("http")
async def add_request_id(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Request-Id"] = uuid.uuid4().hex
    return response


@app.get("/api/v1/products")
async def list_products(limit: int = 20, page: int = 1):
    items = list(PRODUCTS.values())
    return {"items": items[: max(0, min(limit, 100))], "page": page, "total": len(items)}


@app.get("/api/v1/products/{product_id}")
async def get_product(product_id: str):
    product = PRODUCTS.get(product_id)
    if not product:
        raise HTTPException(status_code=404, detail="product not found")
    return product


@app.post("/api/v1/orders", status_code=201)
async def create_order(order: OrderRequest):
    if order.product_id not in PRODUCTS:
        raise HTTPException(status_code=404, detail="product not found")
    return {"order_id": uuid.uuid4().hex, "product_id": order.product_id, "quantity": order.quantity}


@app.get("/api/v1/users/{user_id}")
async def get_user(user_id: int):
    if user_id <= 0:
        raise HTTPException(status_code=400, detail="invalid user id")
    return {"user_id": user_id, "name": "Demo User", "plan": "premium"}


@app.post("/api/v1/login")
async def login(payload: dict):
    email = str(payload.get("email", ""))
    password = str(payload.get("password", ""))
    if not email or not password:
        raise HTTPException(status_code=422, detail="email and password required")
    if password == "wrong":
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": "demo-token"}


@app.get("/health")
async def health():
    return {"status": "ok"}
