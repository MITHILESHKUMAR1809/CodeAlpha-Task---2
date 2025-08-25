import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

# Create a session
s = requests.Session()
s.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36 Edg/139.0.0.0"

# Function to get all forms
def get_forms(url):
    soup = BeautifulSoup(s.get(url).content, "html.parser")
    return soup.find_all("form")

# Extract form details
def form_details(form):
    details = {}
    action = form.attrs.get("action")
    method = form.attrs.get("method", "get").lower()
    inputs = []

    for input_tag in form.find_all("input"):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        input_value = input_tag.attrs.get("value", "")
        inputs.append({
            "type": input_type,
            "name": input_name,
            "value": input_value
        })

    details["action"] = action
    details["method"] = method
    details["inputs"] = inputs
    return details

# Check response for SQL error messages
def vulnerable(response):
    errors = {
        "quoted string not properly terminated",
        "unclosed quotation mark after the character string",
        "you have an error in your sql syntax",
        "mysql_fetch",
        "syntax error"
    }
    for error in errors:
        if error in response.text.lower():
            return True
    return False

# SQL Injection Scanner
def sql_injector_scan(url):
    forms = get_forms(url)
    print(f"[+] Detected {len(forms)} forms on {url}")

    for form in forms:
        details = form_details(form)
        target_url = urljoin(url, details["action"])

        for i in "\"'":
            data = {}
            for input_tag in details["inputs"]:
                if input_tag["type"] == "hidden" or input_tag["value"]:
                    data[input_tag["name"]] = input_tag["value"] + i
                elif input_tag["type"] != "submit":
                    data[input_tag["name"]] = f"test{i}"

            if details["method"] == "post":
                res = s.post(target_url, data=data)
            else:
                res = s.get(target_url, params=data)

            if vulnerable(res):
                print(f"[!!!] SQL Injection vulnerability detected in {target_url}")
                print("[Form Details]:", details)
                break
        else:
            print(f"[OK] No SQL Injection vulnerability detected in {target_url}")

if __name__ == "__main__":
    # Example target (replace with your test URL)
    url = "http://facebook.com/"  
    sql_injector_scan(url)
