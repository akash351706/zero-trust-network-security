"""Run once in the VM (no sudo): ~/score-env/bin/python aws_keys_setup.py
Asks for the zt-bridge access key WITHOUT showing it, saves it in ~/.aws, then checks it can call the Lambda."""
import getpass, json, os

REGION = "ap-south-1"


def main():
    print("Paste with Ctrl+Shift+V, then press Enter. Nothing will appear on screen - that is normal.")
    key = getpass.getpass("Access key ID: ").strip()
    secret = getpass.getpass("Secret access key: ").strip()
    if len(key) != 20 or len(secret) != 40:
        raise SystemExit(f"Not saved: lengths are {len(key)} and {len(secret)}, expected 20 and 40. Run again.")
    folder = os.path.expanduser("~/.aws")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for name, text in (("credentials", f"[default]\naws_access_key_id = {key}\naws_secret_access_key = {secret}\n"),
                       ("config", f"[default]\nregion = {REGION}\n")):
        path = os.path.join(folder, name)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
    import boto3
    r = boto3.client("lambda", region_name=REGION).invoke(
        FunctionName="zt-block", Payload=json.dumps({"action": "unblock", "ip": "10.20.1.50", "reason": "key check"}).encode())
    print("AWS answered:", r["Payload"].read().decode()[:200])


if __name__ == "__main__":
    main()
