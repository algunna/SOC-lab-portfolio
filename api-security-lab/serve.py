"""Start an explicitly local synthetic API; do not proxy, expose, or publish it."""
import argparse
import uvicorn
from app import Runtime, create_app

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port",type=int,default=8766)
    args=parser.parse_args()
    runtime=Runtime()
    try:
        tokens=runtime.issue()
        print("Ephemeral training tokens (expires in 30 minutes; keep this terminal private, never commit):", flush=True)
        for actor,token in tokens.items():
            print(f"{actor}: {token}",flush=True)
        del tokens
        uvicorn.run(create_app(runtime),host="127.0.0.1",port=args.port,access_log=False,proxy_headers=False)
    finally:
        runtime.close()
