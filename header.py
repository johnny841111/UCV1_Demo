import hashlib
import hmac
import base64
from email.utils import formatdate # 更推薦用於生成 HTTP Date

def generate_digest(payload: str) -> str:
    """Generate SHA-256 digest of the request body"""
    hash_obj = hashlib.sha256(payload.encode('utf-8'))
    digest = hash_obj.digest()
    return f"SHA-256={base64.b64encode(digest).decode('utf-8')}"

def generate_date() -> str:
    """
    Generate current date in HTTP format (RFC 7231).
    使用 email.utils.formatdate 確保跨平台的格式兼容性
    """
    return formatdate(timeval=None, localtime=False, usegmt=True)

def generate_signature_header(host: str, resource: str, digest: str, date: str, merchant_id: str, api_key: str, shared_secret: str) -> str:
    """
    Generate signature for CyberSource API requests
    Added 'host' parameter to support switching between Test and Production
    """
    # 注意：這裡的 host 必須與實際發送請求的 URL host 完全一致
    signature_string = (
        f"host: {host}\n"
        f"date: {date}\n"
        f"(request-target): post {resource}\n"
        f"digest: {digest}\n"
        f"v-c-merchant-id: {merchant_id}"
    )
    # print("Signature String (for debug):\n", signature_string)
    
    try:
        shared_secret_bytes = base64.b64decode(shared_secret)
    except Exception as e:
        raise ValueError(f"Invalid SHARED_SECRET_KEY: {str(e)}")
    
    signature_hash = hmac.new(
        shared_secret_bytes,
        msg=signature_string.encode('utf-8'),
        digestmod=hashlib.sha256
    ).digest()
    
    signature = base64.b64encode(signature_hash).decode('utf-8')
    
    return (
        f'keyid="{api_key}", '
        'algorithm="HmacSHA256", '
        'headers="host date (request-target) digest v-c-merchant-id", '
        f'signature="{signature}"'
    )