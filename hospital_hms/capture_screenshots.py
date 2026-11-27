"""
capture_screenshots.py
Captures real headless Chrome screenshots of the running Streamlit app
(http://localhost:8501) for inclusion in the Assignment 4 PDF Report:
1. GDPR Consent Banner & Login Screen
2. Admin Dashboard — Raw & Anonymized Data + GDPR Retention Timer
3. Admin Dashboard — Anonymize & Fernet Reversible Decryption
4. Admin Dashboard — Integrity Audit Log (with Filters)
5. Admin Dashboard — Real-Time Activity Graphs & CSV Backups
6. Doctor Dashboard — Anonymized Patient Records Only
"""

from pathlib import Path
import time

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


OUTPUT_DIR = Path(__file__).resolve().parent.parent / "report_assets"
URL = "http://localhost:8501"


def wait_streamlit_idle(driver, pause: float = 2.0) -> None:
    time.sleep(pause)
    WebDriverWait(driver, 20).until(
        lambda d: len(d.find_elements(By.CSS_SELECTOR, "[data-testid='stAppViewContainer']")) > 0
    )
    time.sleep(1.0)


def click_button_containing(driver, text: str) -> None:
    btn = WebDriverWait(driver, 15).until(
        EC.element_to_be_clickable((By.XPATH, f"//button[contains(., '{text}')]"))
    )
    btn.click()


def click_tab_containing(driver, text: str) -> None:
    tab = WebDriverWait(driver, 15).until(
        EC.element_to_be_clickable((By.XPATH, f"//button[@role='tab' and contains(., '{text}')]"))
    )
    tab.click()


def capture_all() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1440,950")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    options.add_argument("--force-device-scale-factor=1.25")

    driver = webdriver.Chrome(options=options)
    try:
        driver.get(URL)
        wait_streamlit_idle(driver, 3.5)

        # 1. GDPR Consent Banner
        driver.save_screenshot(str(OUTPUT_DIR / "00_gdpr_consent.png"))

        # Click Accept Consent -> Login Page
        click_button_containing(driver, "I Acknowledge")
        wait_streamlit_idle(driver, 2.5)
        driver.save_screenshot(str(OUTPUT_DIR / "01_login_screen.png"))

        # 2. Login as Admin
        inputs = WebDriverWait(driver, 15).until(
            EC.presence_of_all_elements_located((By.CSS_SELECTOR, "input"))
        )
        inputs[0].clear()
        inputs[0].send_keys("admin")
        inputs[1].clear()
        inputs[1].send_keys("admin123")
        click_button_containing(driver, "Login")
        wait_streamlit_idle(driver, 3.0)
        driver.save_screenshot(str(OUTPUT_DIR / "02_admin_dashboard.png"))

        # 3. Anonymize & Fernet Decrypt Tab
        click_tab_containing(driver, "Fernet")
        wait_streamlit_idle(driver, 2.0)
        click_button_containing(driver, "Anonymize & Encrypt All Records")
        wait_streamlit_idle(driver, 3.0)
        click_tab_containing(driver, "Fernet")
        wait_streamlit_idle(driver, 1.5)
        click_button_containing(driver, "Decrypt Selected Record")
        wait_streamlit_idle(driver, 2.0)
        driver.save_screenshot(str(OUTPUT_DIR / "03_anonymize_fernet.png"))

        # 4. Integrity Audit Log Tab
        click_tab_containing(driver, "Integrity Audit Log")
        wait_streamlit_idle(driver, 2.5)
        driver.save_screenshot(str(OUTPUT_DIR / "04_audit_log.png"))

        # 5. Analytics & Backups Tab
        click_tab_containing(driver, "Analytics")
        wait_streamlit_idle(driver, 3.0)
        driver.save_screenshot(str(OUTPUT_DIR / "05_analytics_backups.png"))

        # 6. Logout and Login as Doctor
        click_button_containing(driver, "Logout")
        wait_streamlit_idle(driver, 2.5)
        inputs = WebDriverWait(driver, 15).until(
            EC.presence_of_all_elements_located((By.CSS_SELECTOR, "input"))
        )
        inputs[0].clear()
        inputs[0].send_keys("Dr. Bob")
        inputs[1].clear()
        inputs[1].send_keys("doc123")
        click_button_containing(driver, "Login")
        wait_streamlit_idle(driver, 3.0)
        driver.save_screenshot(str(OUTPUT_DIR / "06_doctor_anonymized.png"))

        print("All screenshots captured successfully in:", OUTPUT_DIR)
    finally:
        driver.quit()


if __name__ == "__main__":
    capture_all()
