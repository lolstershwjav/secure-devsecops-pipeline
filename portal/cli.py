"""Create an initial lab user interactively: no default passwords."""
import argparse,os,getpass
from .db import initialize,add_user

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("username")
    p.add_argument("--role",choices=("admin","analyst"),default="analyst")
    args=p.parse_args()
    db=os.environ.get("PORTAL_DB","data/incident.db")
    password=getpass.getpass("Password (12–128 characters): ")
    if password!=getpass.getpass("Confirm: "):raise SystemExit("Passwords do not match")
    initialize(db)
    add_user(db,args.username,password,args.role)
    print("User created.")
if __name__=="__main__":main()
