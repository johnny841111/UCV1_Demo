# app.py
from flask import Flask, request, jsonify, make_response, send_from_directory
from flask_cors import CORS
import requests
import json
from header import generate_digest, generate_date, generate_signature_header

app = Flask(__name__, static_url_path='/public', static_folder='public')

# CORS configuration

CORS(app, resources={
    r"/*": {
        "origins": ["https://localhost:3100", "https://127.0.0.1:3100","https://127.0.0.1.nip.io:3100"],
        "methods": ["GET", "POST", "OPTIONS"],
        "allow_headers": ["*"]
    }
})

# --- Constants for authentication ---
MERCHANT_ID = "testrest"  # 替換為您的 Merchant ID
CYBS_KEY = "testrest"  # 替換為您的 Key ID
SHARED_SECRET_KEY = "testrest"  # 替換為您的 Shared Secret Key

# API Host 設定
# 測試環境: apitest.cybersource.com
# 正式環境: api.cybersource.com
API_HOST = "api.cybersource.com" 

@app.route('/')
def root():
    """提供前端首頁"""
    return send_from_directory('public', 'index.html')

### STEP 1: Get Capture Context
@app.route('/api/get-capture-context', methods=['POST'])
def get_capture_context():
    try:
        # 1. 獲取前端傳來的金額
        data = request.get_json()
        if not data or 'price' not in data:
            return jsonify({"detail": "Missing price parameter"}), 400
            
        price = data['price']

        # 2. 建構 CyberSource Payload
  # 2. v1 正確 Payload（已修正 data 包裝 + consumerAuthentication）
        payload = {
            "targetOrigins": ["https://127.0.0.1.nip.io:3100"],# 
            #"clientVersion": "1.0",                  
            "allowedCardNetworks": ["VISA", "MASTERCARD"],
            "allowedPaymentTypes": ["PANENTRY"], 
            "country": "TW",
            "locale": "zh_TW",
            
            # 3DS 設定（v1 必須用字串）
            "completeMandate": { 
                "type": "PREFER_AUTH",
                "consumerAuthentication": "3DS"      # ← 改成字串 "3DS"
            },
            
            # 關鍵：orderInformation 要包在 data 裡
            "data": {
                "orderInformation": {
                    "amountDetails": {
                        "totalAmount": f"{float(price):.2f}", 
                        "currency": "TWD"
                    }
                }
            }
        }
        
        payload_str = json.dumps(payload)
        
        # 3. 生成安全標頭 (Security Headers)
        date = generate_date()
        digest = generate_digest(payload_str)
        
        resource_path = "/uc/v1/sessions"
        # 注意：這裡將 API_HOST 傳入，確保簽章與實際請求的 Host 一致
        signature = generate_signature_header(
            API_HOST,                   # 傳入 Host
            resource_path,  # Resource Path
            digest, 
            date, 
            MERCHANT_ID, 
            CYBS_KEY, 
            SHARED_SECRET_KEY
        )

        # 4. 呼叫 CyberSource API
        url = f"https://{API_HOST}/uc/v1/sessions"
        
        headers = {
            "Content-Type": "application/json",
            "Host": API_HOST,
            "Date": date,
            "Digest": digest,
            "v-c-merchant-id": MERCHANT_ID,
            "Signature": signature
        }

        # 使用 requests 發送同步 POST 請求
        response = requests.post(url, data=payload_str, headers=headers)
        
        # 檢查回應狀態 (若非 200 會拋出異常)
        response.raise_for_status()
        
        # 5. 回傳結果 (Capture Context JWT)
        # 前端 SDK 需要純文字格式的 JWT
        resp = make_response(response.text)
        resp.mimetype = "text/plain"
        return resp

    except requests.exceptions.HTTPError as http_err:
        print(f"CyberSource API Error: {response.text}")
        return jsonify({"detail": f"Upstream Error: {response.status_code}", "body": response.text}), response.status_code
    except Exception as err:
        print(f"Server Error: {err}")
        return jsonify({"detail": str(err)}), 500

if __name__ == "__main__":
    # 啟動 Flask 伺服器 (HTTPS)
    # 確保 server.key 和 server.cert 位於同一目錄下
   app.run(
        host="0.0.0.0",
        port=3100,
        debug=True,
        ssl_context="adhoc"
    )