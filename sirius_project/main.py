import json
import os
import sys
import sqlite3
import subprocess
import tempfile
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="Код под защитой (на базе Bandit)",
    description="Проверка безопасности учебного кода через Bandit + педагогические объяснения из БД"
)

class CodeRequest(BaseModel):
    code: str


def run_bandit(code_text: str) -> list:
    """
    Сохраняет код во временный файл, прогоняет через Bandit
    и возвращает список найденных проблем в виде словарей.
    """
    # 1. Создаем временный .py файл
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as tmp:
        tmp.write(code_text)
        tmp_path = tmp.name

    try:
        # 2. Запускаем команду: bandit -f json путь_к_файлу
        result = subprocess.run(
            [sys.executable, "-m", "bandit", "-f", "json", tmp_path],
            capture_output=True,
            text=True
        )
        # Bandit возвращает код 1, если нашел ошибки в коде — это нормально,
        # поэтому просто парсим его вывод из stdout
        if result.stdout:
            data = json.loads(result.stdout)
            return data.get("results", [])
        return []
    finally:
        # 3. Обязательно удаляем временный файл после проверки
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def get_explanation_from_db(rule_code: str, line: int, snippet: str, raw_msg: str):
    """Ищет объяснение в базе данных по коду ошибки Bandit (например, B307)"""
    conn = sqlite3.connect("code_guard.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM rules WHERE rule_code = ?", (rule_code,))
    rule = cursor.fetchone()

    if not rule:
        conn.close()
        # Если Bandit нашел какую-то редкую ошибку, которой еще нет в нашей БД
        return {
            "line": line,
            "rule_code": rule_code,
            "severity": "info",
            "title": f"Замечание безопасности ({rule_code})",
            "description": f"Анализатор зафиксировал потенциальную проблему в строке {line}: {raw_msg}",
            "recommendation": "Проверьте этот участок кода на соответствие правилам безопасности.",
            "examples": []
        }

    cursor.execute("SELECT bad_code, good_code FROM rule_examples WHERE rule_id = ?", (rule['id'],))
    examples = cursor.fetchall()
    conn.close()

    context = {"line": line, "snippet": snippet.strip()}

    return {
        "line": line,
        "rule_code": rule_code,
        "severity": rule['severity'],
        "title": rule['title'],
        "description": rule['description_template'].format(**context),
        "recommendation": rule['recommendation_template'].format(**context),
        "examples": [dict(ex) for ex in examples]
    }


@app.post("/analyze", summary="Проверить код через Bandit")
def analyze_code(payload: CodeRequest):
    if not payload.code.strip():
        raise HTTPException(status_code=400, detail="Передан пустой код")

    # 1. Запускаем внешний статический анализатор Bandit
    bandit_issues = run_bandit(payload.code)

    # 2. Переводим каждую находку Bandit на понятный язык через нашу БД
    report = []
    for issue in bandit_issues:
        rule_code = issue.get("test_id")          # Например: "B307" или "B105"
        line = issue.get("line_number")           # Номер строки
        snippet = issue.get("code", "")           # Проблемный фрагмент кода
        raw_msg = issue.get("issue_text", "")     # Оригинальный текст Bandit на английском

        card = get_explanation_from_db(rule_code, line, snippet, raw_msg)
        report.append(card)

    return {
        "status": "success",
        "analyzer": "Bandit",
        "total_errors": len(report),
        "violations": report
    }
