# Lab 04 — Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

**Студент:** Громик Святослав Андрійович
**Група:** КБ-21з
**Варіант:** 3

## Мета роботи

Отримання інформації про вразливості через NVD Web API, перевірка структури відповідей, обробка мережевих помилок та автоматизоване тестування Python-коду за допомогою pytest.

## Індивідуальне завдання

Для варіанта №3 встановлено правило:

- Поріг CVSS: 7.0.
- Поле: `privilegesRequired`.
- Очікуване значення: `NONE`.

Рішення `review` приймається, якщо CVSS не менше 7.0 та `privilegesRequired` дорівнює `NONE`.

## Структура проєкту

```text
labs/lab04/
├── data/
│   └── nvd_sample.json
├── tests/
│   ├── conftest.py
│   ├── test_analysis.py
│   ├── test_api_client.py
│   └── test_cli.py
├── __init__.py
├── analysis.py
├── api_client.py
├── main.py
└── README.md
```

## Встановлення залежностей

```powershell
python -m pip install -r requirements.txt
```

## Запуск із локальним JSON

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

## Запуск із NVD API

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

API: https://services.nvd.nist.gov/rest/json/cves/2.0

За потреби можна використовувати змінну середовища `NVD_API_KEY`.

## Автоматизоване тестування

```powershell
python -m pytest labs/lab04/tests -v
```

Результат: 25 passed.

## Перевірка Ruff

```powershell
python -m ruff check labs/lab04
python -m ruff format --check labs/lab04
```

Результати:
- Ruff: All checks passed!
- Форматування: 10 files already formatted.

## Висновок

Під час лабораторної роботи реалізовано клієнт для взаємодії з NVD Web API, перевірку та аналіз отриманих даних, обробку помилок і командний інтерфейс. Створено автоматизовані тести для перевірки нормальних, граничних та помилкових сценаріїв. Усі 25 тестів успішно пройшли. Також виконано реальний запит до NVD API та перевірено роботу програми з локальним JSON-файлом.