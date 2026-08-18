# 1. Khối code gây lỗi
# payload = jwt.get_unverified_claims(token)
# get_unverified_claims() chỉ đọc payload bên trong JWT mà không xác minh chữ ký
# Nếu dùng get_unverified_claims(), server tin luôn phần payload mà client gửi lên.
# mà không cần biết SECRET_KEY. Vì server không kiểm tra signature, payload giả vẫn được sử dụng.
# Ngoài ra, get_unverified_claims() cũng không thực hiện kiểm tra exp, nên token hết hạn vẫn có thể được sử dụng.

# Lỗi 1 — Không kiểm tra chữ ký
# jwt.get_unverified_claims(token)
# Token bị sửa vẫn có thể được chấp nhận.

# Lỗi 2 — Không kiểm tra thời hạn
# Token có exp đã hết hạn vẫn được sử dụng.

# Lỗi 3 — Không kiểm tra is_active
# Code hiện tại chỉ kiểm tra:
# user = USERS.get(username)
# nhưng không có:
# if not user["is_active"]:
# bob dù đã bị khóa vẫn truy cập /users/me.

# Test case	                Kết quả mong đợi	Kết quả hiện tại
# Token hợp lệ của Alice	200 OK	            200 OK
# Token Alice hết hạn	    401 Unauthorized	200 OK
# Token Bob đang bị khóa	403 Forbidden	    200 OK
# Token bị sửa sub	        401 Unauthorized	Có thể 200 OK nếu sub trỏ tới user tồn tại

from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError, ExpiredSignatureError


app = FastAPI()

SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}


@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):

    if username not in USERS:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }


def get_current_user(
    token: str = Depends(oauth2_scheme)
):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

    except ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired"
        )

    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

    username = payload.get("sub")

    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject"
        )

    user = USERS.get(username)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    return user


@app.get("/users/me")
def read_current_user(
    current_user: dict = Depends(get_current_user)
):
    return current_user