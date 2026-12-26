import hashlib
import os
import random


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def reset_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))


def backup(folder):
    os.system("tar -czf backup.tar.gz " + folder)


def run_report(expression):
    return eval(expression)


def is_admin(user):
    if user.role == None:
        return False
    return user.role == "admin"
