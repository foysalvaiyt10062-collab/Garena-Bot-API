import os
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse

app = FastAPI()

@app.get("/")
def read_root():
    return {"status": "API is running perfectly!"}

@app.get("/bio")
def generate_bio(
    bio: str = Query("Hello", max_length=179),
    amount: int = Query(1, ge=1, le=5),
    key: str = Query("")
):
    API_SECRET = os.environ.get("API_SECRET", "foysal_vai")
    if key != API_SECRET:
        return JSONResponse(status_code=401, content={"error": "Invalid Key"})
    
    return {
        "ok": True,
        "requested": amount,
        "generated": 1,
        "accounts": [{"uid": "123456", "name": "FOYSAL¹²³⁴⁵⁶", "bio": bio}]
    }
