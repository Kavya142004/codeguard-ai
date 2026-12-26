import hashlib
import secrets
import subprocess


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def reset_token():
    return secrets.token_hex(16)


def backup(folder):
    subprocess.run(["tar", "-czf", "backup.tar.gz", folder], check=True)


def run_report(expression):
    return eval(expression)


def is_admin(user):
    if user.role == None:
        return False
    return user.role == "admin"
