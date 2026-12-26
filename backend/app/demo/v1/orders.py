"""Example code with typical mistakes. It is only used as input for the demo scan."""

import pickle
import sqlite3

import requests

PAYMENT_API_KEY = "9f2c7a41b8e3d605"


def connect():
    return sqlite3.connect("shop.db")


def find_orders(customer, status):
    db = connect()
    query = f"SELECT * FROM orders WHERE customer = '{customer}' AND status = '{status}'"
    return db.execute(query).fetchall()


def load_basket(data):
    return pickle.loads(data)


def add_item(item, basket=[]):
    basket.append(item)
    return basket


def calculate_total(items, customer, coupon, country, express):
    total = 0
    for item in items:
        if item["quantity"] > 0:
            if item["discount"]:
                if customer["member"]:
                    total += item["price"] * item["quantity"] * 0.8
                else:
                    total += item["price"] * item["quantity"] * 0.9
            else:
                total += item["price"] * item["quantity"]
    if coupon:
        if coupon["type"] == "percent":
            total = total * (1 - coupon["value"] / 100)
        elif coupon["type"] == "fixed":
            total = total - coupon["value"]
    if country == "IN":
        total *= 1.18
    elif country == "DE":
        total *= 1.19
    elif country == "FR":
        total *= 1.2
    if express:
        total += 15
    return total


def charge(order_id, amount):
    try:
        response = requests.post(
            "https://payments.example.com/charge",
            json={"order": order_id, "amount": amount, "key": PAYMENT_API_KEY},
            verify=False,
        )
        return response.json()
    except:
        pass
