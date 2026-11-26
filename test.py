import json
import sys
import urllib.request
import urllib.error

# Проверка портов: сначала NodePort (Kubernetes), затем локальные
GATEWAY_URLS = ["http://localhost:8000/api/v1/query", "http://localhost:30080/api/v1/query"]
AUTH_URLS    = ["http://localhost:8002/login",        "http://localhost:30082/login"]

def make_request(url, method="GET", headers=None, body=None):
    if headers is None:
        headers = {}
    data = json.dumps(body).encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            status = resp.status
            resp_body = json.loads(resp.read().decode("utf-8"))
            return status, resp_body
    except urllib.error.HTTPError as e:
        status = e.code
        err_body = e.read().decode("utf-8")
        try:
            err_json = json.loads(err_body)
        except Exception:
            err_json = {"detail": err_body}
        return status, err_json
    except Exception as e:
        return None, {"error": str(e)}

def find_working_endpoints():
    auth_endpoint = None
    gateway_endpoint = None
    
    for u in AUTH_URLS:
        status, _ = make_request(u, method="POST", headers={"Content-Type": "application/json"}, body={"username": "analyst_ivanov"})
        if status in [200, 401, 422]:
            auth_endpoint = u
            break
            
    for u in GATEWAY_URLS:
        status, _ = make_request(u, method="POST", headers={"Content-Type": "application/json"}, body={"table_path": "test", "operation": "read"})
        if status in [200, 401, 403, 422]:
            gateway_endpoint = u
            break
            
    return auth_endpoint, gateway_endpoint

def run_all_tests():
    print(" ВЕРИФИКАЦИЯ ПАТТЕРНА БЕЗОПАСНОСТИ И ТЕСТИРОВАНИЕ УГРОЗЫ УБИ.097")
    
    auth_url, gateway_url = find_working_endpoints()
    if not auth_url or not gateway_url:
        print("Не удалось достучаться до сервисов в кластере Kubernetes.")
        print(f"Auth URL проверен: {AUTH_URLS}")
        print(f"Gateway URL проверен: {GATEWAY_URLS}")
        print("Убедитесь, что поды работают")
        sys.exit(1)
        
    print(f"[*] Точка аутентификации: {auth_url}")
    print(f"[*] Точка перехвата (PEP): {gateway_url}\n")

    # ТЕСТ 1: Штатный легитимный доступ
    print("-" * 70)
    print("[ТЕСТ 1] Легитимный аналитик запрашивает разрешенные отчеты")
    print("         Таблица: //home/analytics/reports | Роль: analyst")
    print("-" * 70)
    
    status, auth_data = make_request(auth_url, method="POST", 
                                     headers={"Content-Type": "application/json"},
                                     body={"username": "analyst_ivanov"})
    token_analyst = auth_data.get("access_token")
    print(f"-> 1. Получен токен JWT: {token_analyst[:30]}...")
    
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token_analyst}"
    }
    
    status, result = make_request(gateway_url, method="POST", headers=headers,
                                  body={"table_path": "//home/analytics/reports", "operation": "read"})
    print(f"-> 2. Ответ шлюза PEP: HTTP {status}")
    print(f"     Тело ответа: {json.dumps(result, ensure_ascii=False, indent=2)}")
    assert status == 200, f"Ожидался 200, получен {status}"
    print("[РЕЗУЛЬТАТ] ТЕСТ 1 ПРОЙДЕН: Данные получены без блокировок.\n")

    # ТЕСТ 2: Атака УБИ.097
    print("-" * 70)
    print("[ТЕСТ 2] АТАКА УБИ.097: Попытка несанкционированного чтения ПДн")
    print("         Таблица: //home/analytics/clients_pii")
    print("         Коллизия: Шлюз (Permit) vs YTsaurus Cypress ACL (Deny)")
    print("-" * 70)
    
    status, result = make_request(gateway_url, method="POST", headers=headers,
                                  body={"table_path": "//home/analytics/clients_pii", "operation": "read"})
    print(f"-> Ответ шлюза PEP: HTTP {status} (Ожидался 403 Forbidden)")
    print(f"   Вердикт защиты: {json.dumps(result, ensure_ascii=False, indent=2)}")
    assert status == 403, f"Ожидался 403, получен {status}"
    print("[РЕЗУЛЬТАТ] ТЕСТ 2 ПРОЙДЕН: Угроза УБИ.097 успешно нейтрализована паттерном.\n")

    # ТЕСТ 3: Неавторизованный запрос
    print("-" * 70)
    print("[ТЕСТ 3] Попытка обращения с поддельным/поврежденным токеном")
    print("-" * 70)
    bad_headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer bad.token.signature"
    }
    status, result = make_request(gateway_url, method="POST", headers=bad_headers,
                                  body={"table_path": "//home/analytics/reports", "operation": "read"})
    print(f"-> Ответ шлюза PEP: HTTP {status} (Ожидался 401 Unauthorized)")
    print(f"   Вердикт: {json.dumps(result, ensure_ascii=False, indent=2)}")
    assert status == 401, f"Ожидался 401, получен {status}"
    print("[РЕЗУЛЬТАТ] ТЕСТ 3 ПРОЙДЕН: Невалидный запрос отсечен на внешнем периметре.\n")


    # ТЕСТ 4: Нарушение правила R5
    print("-" * 70)
    print("[ТЕСТ 4] Нарушитель с глубиной делегирования = 3 (лимит <= 2)")
    print("         Субъект: hacker_petrov (delegated_by: lead_analyst)")
    print("-" * 70)
    
    # Генерируем токен с превышением лимита R5 (depth = 3)
    import jwt, time
    hacker_payload = {
        "sub": "user_petrov",
        "role": "analyst",
        "department": "marketing",
        "clearance": "public",
        "delegated_by": "lead_analyst",
        "delegation_depth": 3,
        "exp": int(time.time()) + 3600
    }
    token_hacker = jwt.encode(hacker_payload, "k8s-cluster-super-secret-jwt-signing-key", algorithm="HS256")    
    hacker_headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token_hacker}"
    }
    status, result = make_request(gateway_url, method="POST", headers=hacker_headers,
                                  body={"table_path": "//home/analytics/reports", "operation": "read"})
    print(f"-> Ответ шлюза PEP: HTTP {status} (Ожидался 403 Forbidden)")
    print(f"   Вердикт PDP: {json.dumps(result, ensure_ascii=False, indent=2)}")
    assert status == 403, f"Ожидался 403, получен {status}"
    print("[РЕЗУЛЬТАТ] ТЕСТ 4 ПРОЙДЕН: Нарушение правила R5 заблокировано.\n")

if __name__ == "__main__":
    run_all_tests()
