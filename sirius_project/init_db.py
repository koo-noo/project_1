import sqlite3

def init_database():
    conn = sqlite3.connect("code_guard.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS categories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        slug TEXT UNIQUE NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        category_id INTEGER,
        rule_code TEXT UNIQUE NOT NULL,
        title TEXT NOT NULL,
        description_template TEXT NOT NULL,
        recommendation_template TEXT NOT NULL,
        severity TEXT NOT NULL,
        FOREIGN KEY (category_id) REFERENCES categories (id)
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS rule_examples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id INTEGER,
        bad_code TEXT NOT NULL,
        good_code TEXT NOT NULL,
        FOREIGN KEY (rule_id) REFERENCES rules (id)
    )
    """)

    cursor.execute("DELETE FROM rule_examples")
    cursor.execute("DELETE FROM rules")
    cursor.execute("DELETE FROM categories")

    # Категория 1: Безопасность и секреты
    cursor.execute("INSERT INTO categories (name, slug) VALUES (?, ?)", 
                   ("Безопасность и секреты в коде", "security"))
    cat_id = cursor.lastrowid

    # Правило 1: B307 (код ошибки из Bandit для eval)
    cursor.execute("""
        INSERT INTO rules (category_id, rule_code, title, description_template, recommendation_template, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        cat_id,
        "B307",
        "Использование небезопасной функции eval()",
        "В строке {line} обнаружен вызов eval(): `{snippet}`. Эта функция выполняет любую строку как код, что позволяет злоумышленнику взломать программу.",
        "Замените eval() на безопасное преобразование типов, например int() или float().",
        "error"
    ))
    rule1_id = cursor.lastrowid

    cursor.execute("INSERT INTO rule_examples (rule_id, bad_code, good_code) VALUES (?, ?, ?)", (
        rule1_id,
        "age = eval(input('Сколько вам лет? '))",
        "age = int(input('Сколько вам лет? '))"
    ))

    # Правило 2: B105 (код ошибки из Bandit для паролей в коде)
    cursor.execute("""
        INSERT INTO rules (category_id, rule_code, title, description_template, recommendation_template, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        cat_id,
        "B105",
        "Секрет или пароль записан прямо в коде",
        "В строке {line} вы сохранили пароль прямо в тексте программы: `{snippet}`. Если вы поделитесь файлом, пароль увидят все.",
        "Никогда не храните пароли в коде. Запрашивайте их у пользователя через input() или используйте переменные окружения.",
        "warning"
    ))
    rule2_id = cursor.lastrowid

    cursor.execute("INSERT INTO rule_examples (rule_id, bad_code, good_code) VALUES (?, ?, ?)", (
        rule2_id,
        "password = 'super_secret_password123'",
        "password = input('Введите пароль: ')"
    ))

    conn.commit()
    conn.close()
    print("База успешно обновлена кодами Bandit (B307, B105)!")

if __name__ == "__main__":
    init_database()