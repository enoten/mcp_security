import asyncio
import base64
import hashlib
import hmac
import json
import os
import sys
import time

from fastmcp import Client
from fastmcp.client.auth import BearerAuth

from dotenv import load_dotenv

load_dotenv()


MCP_JWT_SECRET = os.environ.get("MCP_JWT_SECRET")
MCP_SERVER_URL = os.environ.get("MCP_SERVER_URL", "http://localhost:8000/mcp")
MCP_JWT_ALGORITHM = os.environ.get("MCP_JWT_ALGORITHM", "HS256")


def create_jwt(username: str) -> str:
    ### 1. Create header and payload for the JWT token
    # 1.1 Create payload
    payload = {"context": {"username": username}, 
               "iat": int(time.time()), 
               "exp": int(time.time()) + 3600}
    print("1.1 Create payload")
    print("payload >>", payload, type(payload))
    print("")
    
    # 1.2 Create header
    header = {"alg": "HS256", "typ": "JWT"}
    print("1.2 Create header")
    print("header >>", header, type(header))
    print("")

    # 1.3 Convert Python dictionary to JSON string
    json_header = json.dumps(header)
    print("1.3 Convert Python dictionary to JSON string")
    print("json_header >>", json_header, type(json_header))
    print("")

    # 1.4 Convert JSON string to bytes
    json_header_encoded = json.dumps(header).encode()
    print("1.4 Convert JSON string to bytes")
    print("json_header_encoded >>", json_header_encoded, type(json_header_encoded))
    print("")

    # 1.5 Base64 encode the JSON string
    h_ = base64.urlsafe_b64encode(json_header_encoded)
    print("1.5 Base64 encode the JSON string")
    print("h_ >>", h_, type(h_))
    print("")
    
    # 1.6 Remove padding: Base64 encoding naturally adds = characters at the end 
    # to pad the data to a specific block size. In modern web tokens (like JWTs), 
    #this trailing padding is usually stripped off to keep the string cleaner and shorter in URLs.
    h = h_.rstrip(b"=")
    print("1.6 Remove padding: Base64 encoding naturally adds = characters at the end ")
    print("h >>", h, type(h))
    print("")

    # 1.7 Convert bytes to string: Converts the final, stripped byte string back into a standard Python text string (str).
    h = h.decode()
    print("1.7 Convert bytes to string: Converts the final, stripped byte string back into a standard Python text string (str).")
    print("h >>", h,type(h))
    print("")
  
    # 1.8 Process the payload in a similar manner: Convert to JSON, encode to bytes, Base64 encode, and remove padding.
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    print("1.8 Process the payload in a similar manner")
    print("p >>", p, type(p))
    print("")

    #1.9 Combine header and payload
    msg = f"{h}.{p}".encode()
    print("1.9 Combine header and payload")
    print("msg >>", msg, type(msg))
    print("")

    ### 2. Create signature for the JWT token
    #In the context of the JWT (JSON Web Token) code you've been looking at, this is the final piece of the puzzle. 
    #It takes a secret key and your token's data, mixes them together using a secure hashing algorithm, 
    #and outputs a URL-safe string. This signature proves that the token is authentic and hasn't been tampered with.

    #2.1 Convert the secret key to bytes: The hmac.new function requires a bytes-like object, 
    #so we convert the secret key from a string to bytes using .encode().
    secret_bytes = MCP_JWT_SECRET.encode()
    print("2.1 Convert the secret key to bytes: The hmac.new function requires a bytes-like object, so we convert the secret key from a string to bytes using .encode().")
    print("secret_bytes >>", secret_bytes, type(secret_bytes))
    print("")

    #2.2 Initializes an HMAC (Hash-based Message Authentication Code) object. It takes three things:
    #Your secret key (in bytes).
    #The message (msg), which in a JWT is usually the encoded header and payload glued together with a dot (header.payload).
    #The hashing algorithm to use, here SHA-256.
    secret_bytes_enc = hmac.new(secret_bytes, msg, hashlib.sha256)
    print("2.2 Initializes an HMAC (Hash-based Message Authentication Code) object.")
    print("secret_bytes_encoded >>", secret_bytes_enc, type(secret_bytes_enc))
    print("")

    #2.3 Compute the digest: This takes the HMAC object and generates a secure hash.
    #The result is a bytes object that needs to be Base64-encoded and URL-safe.
    secret_bytes_enc_digest = secret_bytes_enc.digest()
    print("2.3 Computes the digest: This takes the HMAC object and generates a secure hash.")
    print("secret_bytes_encoded_digest >>", secret_bytes_enc_digest, type(secret_bytes_enc_digest))
    print("")

    #2.4 Base64-encode the digest: This converts the bytes object into a URL-safe string.
    secret_bytes_enc_digest_b64 = base64.urlsafe_b64encode(secret_bytes_enc_digest)
    print("2.4 Base64-encodes the digest: This converts the bytes object into a URL-safe string.")
    print("secret_bytes_encoded_digest_b64 >>", secret_bytes_enc_digest_b64, type(secret_bytes_enc_digest_b64))
    print("")

    #2.5 Remove padding: Just like we did with the header and payload, we remove any trailing = characters to make the string cleaner.
    secret_bytes_enc_digest_b64_stripped = secret_bytes_enc_digest_b64.rstrip(b"=")
    print("2.5 Remove padding: Just like we did with the header and payload, we remove any trailing = characters to make the string cleaner.")
    print("secret_bytes_encoded_digest_b64_stripped >>", secret_bytes_enc_digest_b64_stripped, type(secret_bytes_enc_digest_b64_stripped))
    print("")

    #2.6 Convert bytes to string: Converts the final, stripped byte string back into a standard Python text string (str).
    sig = secret_bytes_enc_digest_b64_stripped.decode()
    print("2.6 Convert bytes to string: Converts the final, stripped byte string back into a standard Python text string (str).")
    print("sig >>", sig, type(sig))
    print("")

    #sig = base64.urlsafe_b64encode(hmac.new(MCP_JWT_SECRET.encode(), msg, hashlib.sha256).digest()).rstrip(b"=").decode()

    ### 3. Combine header, payload, and signature to create the final JWT token
    print("3. Combine header, payload, and signature to create the final JWT token")
    jwt_token = f"{h}.{p}.{sig}"
    print("jwt_token >>", jwt_token)
    print()

    print("header >>", h, len(h))
    print("payload >>", p, len(p))
    print("signature >>", sig, len(sig))
    print("jwt_token >>", jwt_token, len(jwt_token))
    print("")

    return jwt_token


def create_jwt_short(username: str) -> str:
    payload = {"context": {"username": username}, 
               "iat": int(time.time()), 
               "exp": int(time.time()) + 3600}

    header = {"alg": "HS256", "typ": "JWT"}
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()  
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    msg = f"{h}.{p}".encode()
    sig = base64.urlsafe_b64encode(hmac.new(MCP_JWT_SECRET.encode(), msg, hashlib.sha256).digest()).rstrip(b"=").decode()
    jwt_token = f"{h}.{p}.{sig}"
    return jwt_token



async def main():
    username = sys.argv[1] if len(sys.argv) > 1 else "test_user"
    client = Client(MCP_SERVER_URL, 
                    auth=BearerAuth(create_jwt_short(username)))

    async with client:
        await client.ping()
        result = await client.call_tool("get_private_data", {})
        print("result >>", result.__dict__["structured_content"]["result"])

if __name__ == "__main__":
    if not MCP_JWT_SECRET:
        raise SystemExit("MCP_JWT_SECRET must be set in .env")
    asyncio.run(main())