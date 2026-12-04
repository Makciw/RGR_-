-- Единый скрипт развёртывания защищённой БД корпоративной HR-системы (init.sql)
-- СУБД: PostgreSQL 16/17 | Расширение: pgcrypto
BEGIN;

-- 1. Расширения и пересоздание схем
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DROP SCHEMA IF EXISTS app CASCADE;
DROP SCHEMA IF EXISTS ref CASCADE;
DROP SCHEMA IF EXISTS audit CASCADE;
DROP SCHEMA IF EXISTS stg CASCADE;

CREATE SCHEMA ref;
CREATE SCHEMA app;
CREATE SCHEMA audit;
CREATE SCHEMA stg;

COMMENT ON SCHEMA ref IS 'Справочники и привязка сегментов';
COMMENT ON SCHEMA app IS 'Бизнес-данные HR-системы';
COMMENT ON SCHEMA audit IS 'Журналы аудита и архив';
COMMENT ON SCHEMA stg IS 'Staging-зона загрузки данных';

-- 2. Создание ролей (прикладные, разделение обязанностей SoD, владелец функций, сервисные логин-роли)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_owner') THEN
        CREATE ROLE app_owner NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_reader') THEN
        CREATE ROLE app_reader NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_writer') THEN
        CREATE ROLE app_writer NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor') THEN
        CREATE ROLE auditor NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ddl_admin') THEN
        CREATE ROLE ddl_admin NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dml_admin') THEN
        CREATE ROLE dml_admin NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'security_admin') THEN
        CREATE ROLE security_admin NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'func_owner') THEN
        CREATE ROLE func_owner NOINHERIT NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_hr_msk') THEN
        CREATE ROLE svc_hr_msk LOGIN PASSWORD 'test' NOINHERIT NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_hr_spb') THEN
        CREATE ROLE svc_hr_spb LOGIN PASSWORD 'test' NOINHERIT NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_hr_nsk') THEN
        CREATE ROLE svc_hr_nsk LOGIN PASSWORD 'test' NOINHERIT NOSUPERUSER NOBYPASSRLS;
    END IF;
END $$;

GRANT app_writer TO svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT app_reader, app_writer, auditor TO security_admin WITH ADMIN OPTION;

-- 3. Создание таблиц схемы ref (5 таблиц)
CREATE TABLE ref.ref_segments (
    id SERIAL PRIMARY KEY,
    code VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    description TEXT
);

CREATE TABLE ref.ref_departments (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE
);

CREATE TABLE ref.ref_position (
    id SERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL UNIQUE
);

CREATE TABLE ref.ref_access_roles (
    id SERIAL PRIMARY KEY,
    code VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    sensitivity_level INT NOT NULL CHECK (sensitivity_level BETWEEN 1 AND 5)
);

CREATE TABLE ref.role_segments (
    role_name VARCHAR(100) PRIMARY KEY,
    segment_id INT NOT NULL REFERENCES ref.ref_segments(id) ON DELETE RESTRICT,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE ref.ref_segments IS 'Справочник филиалов (ось изоляции RLS)';
COMMENT ON TABLE ref.ref_departments IS 'Справочник департаментов';
COMMENT ON TABLE ref.ref_position IS 'Справочник должностей';
COMMENT ON TABLE ref.ref_access_roles IS 'Справочник внутренних ролей доступа к ПДн';
COMMENT ON TABLE ref.role_segments IS 'Привязка сервисных логин-ролей к филиалам';

-- 4. Создание таблиц схемы app (5 таблиц)
CREATE TABLE app.app_employees (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    surname VARCHAR(100) NOT NULL,
    patronymic VARCHAR(100),
    email VARCHAR(255) NOT NULL UNIQUE,
    birth_date DATE NOT NULL CHECK (birth_date < CURRENT_DATE),
    department_id INT NOT NULL REFERENCES ref.ref_departments(id) ON DELETE RESTRICT,
    position_id INT NOT NULL REFERENCES ref.ref_position(id) ON DELETE RESTRICT,
    segment_id INT NOT NULL DEFAULT 1 REFERENCES ref.ref_segments(id) ON DELETE RESTRICT
);

CREATE TABLE app.app_salaries (
    id SERIAL PRIMARY KEY,
    employee_id INT NOT NULL REFERENCES app.app_employees(id) ON DELETE CASCADE,
    base_salary NUMERIC(12,2) NOT NULL CHECK (base_salary >= 0),
    effective_from DATE NOT NULL,
    segment_id INT NOT NULL DEFAULT 1 REFERENCES ref.ref_segments(id) ON DELETE RESTRICT
);

CREATE TABLE app.app_employee_contracts (
    id SERIAL PRIMARY KEY,
    employee_id INT NOT NULL REFERENCES app.app_employees(id) ON DELETE CASCADE,
    start_date DATE NOT NULL,
    end_date DATE,
    contract_type VARCHAR(50) NOT NULL,
    segment_id INT NOT NULL DEFAULT 1 REFERENCES ref.ref_segments(id) ON DELETE RESTRICT,
    CONSTRAINT chk_contract_dates CHECK (end_date IS NULL OR end_date >= start_date)
);

CREATE TABLE app.app_documents (
    id SERIAL PRIMARY KEY,
    employee_id INT NOT NULL REFERENCES app.app_employees(id) ON DELETE CASCADE,
    doc_type VARCHAR(50) NOT NULL,
    doc_data_encrypted BYTEA NOT NULL,
    segment_id INT NOT NULL DEFAULT 1 REFERENCES ref.ref_segments(id) ON DELETE RESTRICT
);

CREATE TABLE app.app_employee_access_roles (
    employee_id INT NOT NULL REFERENCES app.app_employees(id) ON DELETE CASCADE,
    role_id INT NOT NULL REFERENCES ref.ref_access_roles(id) ON DELETE RESTRICT,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    segment_id INT NOT NULL DEFAULT 1 REFERENCES ref.ref_segments(id) ON DELETE RESTRICT,
    PRIMARY KEY (employee_id, role_id),
    CONSTRAINT chk_expires CHECK (expires_at IS NULL OR expires_at > granted_at)
);

COMMENT ON TABLE app.app_employees IS 'Карточки сотрудников';
COMMENT ON TABLE app.app_salaries IS 'История должностных окладов сотрудников';
COMMENT ON TABLE app.app_employee_contracts IS 'Трудовые договоры сотрудников';
COMMENT ON TABLE app.app_documents IS 'Зашифрованные документы сотрудников';
COMMENT ON TABLE app.app_employee_access_roles IS 'Матрица назначения ролей доступа сотрудникам';

-- 5. Создание таблиц схемы audit (6 таблиц)
CREATE TABLE audit.audit_sensitive_access_log (
    id BIGSERIAL PRIMARY KEY,
    table_name VARCHAR(255) NOT NULL,
    operation VARCHAR(50) NOT NULL,
    row_id BIGINT,
    username VARCHAR(255) NOT NULL,
    event_time TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit.audit_login_log (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(255) NOT NULL,
    client_ip INET,
    login_time TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit.function_calls (
    id SERIAL PRIMARY KEY,
    call_time TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    function_name VARCHAR(100) NOT NULL,
    caller_role VARCHAR(100) NOT NULL,
    input_params JSONB,
    success BOOLEAN NOT NULL,
    error_message TEXT
);

CREATE TABLE audit.row_change_log (
    id BIGSERIAL PRIMARY KEY,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    table_name TEXT NOT NULL,
    operation VARCHAR(10) NOT NULL CHECK (operation IN ('UPDATE', 'DELETE')),
    record_id TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    segment_id INT,
    old_data JSONB,
    new_data JSONB
);

CREATE TABLE audit.row_change_log_archive (
    LIKE audit.row_change_log INCLUDING DEFAULTS INCLUDING CONSTRAINTS,
    archived_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit.temp_access_log (
    id BIGSERIAL PRIMARY KEY,
    request_time TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    caller_role TEXT NOT NULL,
    operation TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

COMMENT ON TABLE audit.audit_sensitive_access_log IS 'Логи операций DML над чувствительными таблицами';
COMMENT ON TABLE audit.audit_login_log IS 'Журнал подключений пользователей';
COMMENT ON TABLE audit.function_calls IS 'Журнал вызовов SECURITY DEFINER функций';
COMMENT ON TABLE audit.row_change_log IS 'Журнал истории изменений (UPDATE/DELETE) с обезличиванием';
COMMENT ON TABLE audit.row_change_log_archive IS 'Архив журнала изменений row_change_log';
COMMENT ON TABLE audit.temp_access_log IS 'Журнал запросов временных привилегий (Just-In-Time Access)';

-- 6. Создание таблиц схемы stg (3 таблицы)
CREATE TABLE stg.stg_employees_raw (
    id BIGSERIAL PRIMARY KEY,
    external_id VARCHAR(100) NOT NULL,
    source_system VARCHAR(50) NOT NULL,
    raw_json JSONB NOT NULL,
    loaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    status VARCHAR(30) NOT NULL DEFAULT 'новый'
        CHECK (status IN ('новый','в процессе','сделан','ошибка')),
    error_message TEXT
);

CREATE TABLE stg.stg_payroll_upload (
    id BIGSERIAL PRIMARY KEY,
    upload_batch_id UUID NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    employee_external_id VARCHAR(100) NOT NULL,
    period DATE NOT NULL,
    amount NUMERIC(12,2) NOT NULL CHECK (amount >= 0),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    validated BOOLEAN NOT NULL DEFAULT FALSE,
    validation_error TEXT
);

CREATE TABLE stg.stg_etl_errors (
    id BIGSERIAL PRIMARY KEY,
    process_name VARCHAR(100) NOT NULL,
    source_table VARCHAR(255),
    target_table VARCHAR(255),
    error_time TIMESTAMPTZ NOT NULL DEFAULT now(),
    error_message TEXT NOT NULL,
    row_data JSONB,
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    resolved_at TIMESTAMPTZ,
    resolved_by VARCHAR(255)
);

COMMENT ON TABLE stg.stg_employees_raw IS 'Staging: сырые данные сотрудников';
COMMENT ON TABLE stg.stg_payroll_upload IS 'Staging: загрузка зарплатных ведомостей';
COMMENT ON TABLE stg.stg_etl_errors IS 'Staging: ошибки ETL-процессов';

-- 7. Индексы (внешние ключи, аудит и составные индексы с осью сегментации RLS)
CREATE INDEX idx_emp_department ON app.app_employees(department_id);
CREATE INDEX idx_emp_position ON app.app_employees(position_id);
CREATE INDEX idx_sal_employee ON app.app_salaries(employee_id);
CREATE INDEX idx_sal_effective ON app.app_salaries(effective_from);
CREATE INDEX idx_contr_employee ON app.app_employee_contracts(employee_id);
CREATE INDEX idx_docs_employee ON app.app_documents(employee_id);
CREATE INDEX idx_docs_type ON app.app_documents(doc_type);
CREATE INDEX idx_ear_role ON app.app_employee_access_roles(role_id);

CREATE INDEX idx_employees_segment ON app.app_employees(segment_id, department_id);
CREATE INDEX idx_employees_seg_dept_surname ON app.app_employees(segment_id, department_id, surname text_pattern_ops);
CREATE INDEX idx_salaries_segment ON app.app_salaries(segment_id, employee_id);
CREATE INDEX idx_contracts_segment ON app.app_employee_contracts(segment_id, employee_id);
CREATE INDEX idx_documents_segment ON app.app_documents(segment_id, employee_id);
CREATE INDEX idx_ear_segment ON app.app_employee_access_roles(segment_id, employee_id, role_id);

CREATE INDEX idx_audit_event ON audit.audit_sensitive_access_log(event_time);
CREATE INDEX idx_audit_username ON audit.audit_sensitive_access_log(username);
CREATE INDEX idx_login_time ON audit.audit_login_log(login_time);
CREATE INDEX idx_func_calls_time ON audit.function_calls(call_time);
CREATE INDEX idx_row_change_time ON audit.row_change_log(changed_at);
CREATE INDEX idx_row_change_table ON audit.row_change_log(table_name, record_id);
CREATE INDEX idx_row_change_arch_time ON audit.row_change_log_archive(changed_at);
CREATE INDEX idx_temp_access_time ON audit.temp_access_log(request_time);

CREATE INDEX idx_stg_status ON stg.stg_employees_raw(status);
CREATE INDEX idx_stg_batch ON stg.stg_payroll_upload(upload_batch_id);
CREATE INDEX idx_etl_resolved ON stg.stg_etl_errors(resolved);

-- 8. Начальное наполнение данными (справочники, сотрудники по сегментам, зашифрованные документы)
INSERT INTO ref.ref_segments (code, name, description) VALUES
('MSK', 'Московский филиал', 'Головной офис и центральные подразделения'),
('SPB', 'Санкт-Петербургский филиал', 'Северо-Западный региональный центр'),
('NSK', 'Новосибирский филиал', 'Сибирский региональный центр');

INSERT INTO ref.role_segments (role_name, segment_id) VALUES
('svc_hr_msk', 1),
('svc_hr_spb', 2),
('svc_hr_nsk', 3);

INSERT INTO ref.ref_departments (name) VALUES
('Генеральный директорат'),
('Бухгалтерия'),
('Отдел кадров'),
('IT-отдел'),
('Отдел продаж'),
('Юридический отдел'),
('Маркетинг'),
('Служба безопасности'),
('Аналитический отдел'),
('Административный отдел');

INSERT INTO ref.ref_position (title) VALUES
('Генеральный директор'),
('Главный бухгалтер'),
('HR-менеджер'),
('Системный администратор'),
('Менеджер по продажам'),
('Юрист'),
('Маркетолог'),
('Специалист СБ'),
('Аналитик'),
('Офис-менеджер');

INSERT INTO ref.ref_access_roles (code, name, description, sensitivity_level) VALUES
('admin', 'Администратор', 'Полный доступ ко всем данным', 5),
('hr_specialist', 'HR-специалист', 'Доступ к ПДн сотрудников', 4),
('payroll_acc', 'Бухгалтер по зарплате', 'Доступ к зарплатам', 4),
('auditor', 'Аудитор', 'Чтение аудита и ПДн', 4),
('manager', 'Руководитель', 'Доступ к своему отделу', 3),
('employee', 'Сотрудник', 'Доступ к своим данным', 2),
('recruiter', 'Рекрутер', 'Доступ к контактам кандидатов', 3),
('security', 'СБ', 'Доступ к логам безопасности', 4),
('analyst', 'Аналитик', 'Чтение агрегированных данных', 2),
('guest', 'Гость', 'Минимальный доступ', 1);

INSERT INTO app.app_employees
  (name, surname, patronymic, email, birth_date, department_id, position_id, segment_id)
VALUES
('Иван', 'Иванов', 'Иванович', 'ivanov@corp.ru', '1985-03-15', 1, 1, 1),
('Пётр', 'Петров', 'Петрович', 'petrov@corp.ru', '1979-07-22', 2, 2, 1),
('Анна', 'Сидорова', 'Алексеевна', 'sidorova@corp.ru', '1990-11-08', 3, 3, 1),
('Олег', 'Кузнецов', 'Игоревич', 'kuznetsov@corp.ru', '1988-05-30', 4, 4, 2),
('Мария', 'Смирнова', 'Владимировна', 'smirnova@corp.ru', '1992-02-14', 5, 5, 2),
('Дмитрий', 'Волков', 'Сергеевич', 'volkov@corp.ru', '1983-09-19', 6, 6, 2),
('Елена', 'Морозова', 'Дмитриевна', 'morozova@corp.ru', '1991-12-03', 7, 7, 3),
('Сергей', 'Новиков', 'Андреевич', 'novikov@corp.ru', '1986-06-25', 8, 8, 3),
('Татьяна', 'Фёдорова', 'Николаевна', 'fedorova@corp.ru', '1994-04-11', 9, 9, 3),
('Алексей', 'Егоров', 'Павлович', 'egorov@corp.ru', '1987-08-07', 10, 10, 3);

INSERT INTO app.app_salaries (employee_id, base_salary, effective_from, segment_id)
SELECT e.id, s.sal, DATE '2024-01-01', e.segment_id
FROM app.app_employees e
JOIN (VALUES
    (1, 300000.00), (2, 180000.00), (3, 120000.00), (4, 150000.00), (5, 130000.00),
    (6, 140000.00), (7, 110000.00), (8, 125000.00), (9, 115000.00), (10, 100000.00)
) AS s(emp_id, sal) ON e.id = s.emp_id;

INSERT INTO app.app_employee_contracts (employee_id, start_date, end_date, contract_type, segment_id)
SELECT e.id, c.sd, c.ed, c.ct, e.segment_id
FROM app.app_employees e
JOIN (VALUES
    (1, DATE '2015-01-01', NULL::DATE, 'permanent'),
    (2, DATE '2016-03-01', NULL::DATE, 'permanent'),
    (3, DATE '2018-06-01', NULL::DATE, 'permanent'),
    (4, DATE '2019-09-01', NULL::DATE, 'permanent'),
    (5, DATE '2020-02-01', DATE '2025-12-31', 'fixed_term'),
    (6, DATE '2017-05-01', NULL::DATE, 'permanent'),
    (7, DATE '2021-04-01', NULL::DATE, 'permanent'),
    (8, DATE '2014-11-01', NULL::DATE, 'permanent'),
    (9, DATE '2022-01-01', NULL::DATE, 'permanent'),
    (10, DATE '2023-07-01', DATE '2026-07-01', 'fixed_term')
) AS c(emp_id, sd, ed, ct) ON e.id = c.emp_id;

INSERT INTO app.app_documents (employee_id, doc_type, doc_data_encrypted, segment_id)
SELECT e.id, d.dtype, pgp_sym_encrypt(d.dtext, 'secret_key'), e.segment_id
FROM app.app_employees e
JOIN (VALUES
    (1, 'passport', 'Паспорт 4509 123456'),
    (2, 'passport', 'Паспорт 4509 234567'),
    (3, 'passport', 'Паспорт 4509 345678'),
    (4, 'passport', 'Паспорт 4509 456789'),
    (5, 'passport', 'Паспорт 4509 567890'),
    (1, 'inn', 'ИНН 770123456789'),
    (2, 'inn', 'ИНН 770234567890'),
    (3, 'snils', 'СНИЛС 123-456-789 00'),
    (4, 'diploma', 'Диплом ВУЗа №12345'),
    (5, 'medical', 'Мед. заключение')
) AS d(emp_id, dtype, dtext) ON e.id = d.emp_id;

INSERT INTO app.app_employee_access_roles (employee_id, role_id, granted_at, expires_at, segment_id)
SELECT e.id, r.rid, now(), r.exp, e.segment_id
FROM app.app_employees e
JOIN (VALUES
    (1, 1, NULL::TIMESTAMPTZ),
    (2, 3, NULL::TIMESTAMPTZ),
    (3, 2, NULL::TIMESTAMPTZ),
    (3, 7, NULL::TIMESTAMPTZ),
    (4, 4, TIMESTAMPTZ '2026-12-31 23:59:59+03'),
    (5, 5, NULL::TIMESTAMPTZ),
    (6, 6, NULL::TIMESTAMPTZ),
    (7, 6, NULL::TIMESTAMPTZ),
    (8, 8, NULL::TIMESTAMPTZ),
    (9, 9, NULL::TIMESTAMPTZ),
    (10, 6, NULL::TIMESTAMPTZ)
) AS r(emp_id, rid, exp) ON e.id = r.emp_id;

INSERT INTO stg.stg_employees_raw (external_id, source_system, raw_json, status) VALUES
('EXT-001', '1c', '{"name":"Иван","surname":"Иванов"}', 'сделан'),
('EXT-002', '1c', '{"name":"Пётр","surname":"Петров"}', 'сделан'),
('EXT-003', '1c', '{"name":"Анна","surname":"Сидорова"}', 'сделан'),
('EXT-004', 'sap', '{"name":"Олег","surname":"Кузнецов"}', 'сделан'),
('EXT-005', 'sap', '{"name":"Мария","surname":"Смирнова"}', 'в процессе'),
('EXT-006', '1c', '{"name":"Дмитрий","surname":"Волков"}', 'новый'),
('EXT-007', '1c', '{"name":"Елена","surname":"Морозова"}', 'новый'),
('EXT-008', 'csv', '{"name":"Сергей","surname":"Новиков"}', 'ошибка'),
('EXT-009', 'csv', '{"name":"Татьяна","surname":"Фёдорова"}', 'новый'),
('EXT-010', 'csv', '{"name":"Алексей","surname":"Егоров"}', 'новый');

INSERT INTO stg.stg_payroll_upload (upload_batch_id, file_name, employee_external_id, period, amount, validated) VALUES
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-001', '2024-01-01', 300000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-002', '2024-01-01', 180000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-003', '2024-01-01', 120000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-004', '2024-01-01', 150000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-005', '2024-01-01', 130000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-006', '2024-01-01', 140000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-007', '2024-01-01', 110000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-008', '2024-01-01', 125000.00, FALSE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-009', '2024-01-01', 115000.00, TRUE),
(gen_random_uuid(), 'payroll_2024_01.csv', 'EXT-010', '2024-01-01', 100000.00, TRUE);

INSERT INTO stg.stg_etl_errors (process_name, source_table, target_table, error_message, row_data, resolved) VALUES
('load_employees', 'stg.stg_employees_raw', 'app.app_employees', 'Email already exists', '{"email":"iv***@corp.ru"}', TRUE),
('load_employees', 'stg.stg_employees_raw', 'app.app_employees', 'Invalid birth_date', '{"birth_date":"****-**-**"}', FALSE),
('load_employees', 'stg.stg_employees_raw', 'app.app_employees', 'Department not found', '{"department_id":999}', FALSE),
('upload_payroll', 'stg.stg_payroll_upload', 'app.app_salaries', 'Negative amount', '{"amount":"invalid"}', TRUE),
('upload_payroll', 'stg.stg_payroll_upload', 'app.app_salaries', 'Employee not found', '{"employee_external_id":"EXT-999"}', FALSE);

-- 9. Функции безопасности, обезличивания, аудита, архивации и JIT Access

-- 9.1. Определение текущего сегмента с резервным сопоставлением current_user -> segment_id
CREATE OR REPLACE FUNCTION app.current_segment_id()
RETURNS INT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ref, app, pg_catalog
AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.segment_id', TRUE), '')::INT,
        (SELECT segment_id FROM ref.role_segments WHERE role_name = current_user)
    );
$$;

-- 9.2. Установка контекста сеанса (app.segment_id, app.actor_id)
CREATE OR REPLACE FUNCTION app.set_session_ctx(n_segment_id INT, n_actor_id INT DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ref, app, pg_catalog
AS $$
DECLARE
    v_caller TEXT := COALESCE(NULLIF(current_setting('role', TRUE), 'none'), SESSION_USER);
BEGIN
    IF NOT EXISTS (SELECT 1 FROM ref.ref_segments WHERE id = n_segment_id) THEN
        RAISE EXCEPTION 'Сегмент % не существует', n_segment_id;
    END IF;
    IF (SELECT segment_id FROM ref.role_segments WHERE role_name = v_caller) IS NULL THEN
        RAISE EXCEPTION 'Роль % не привязана ни к одному сегменту', v_caller;
    END IF;
    IF (SELECT segment_id FROM ref.role_segments WHERE role_name = v_caller) != n_segment_id THEN
        RAISE EXCEPTION 'Роль % не имеет доступа к сегменту %', v_caller, n_segment_id;
    END IF;

    PERFORM set_config('app.segment_id', n_segment_id::TEXT, FALSE);
    IF n_actor_id IS NOT NULL THEN
        PERFORM set_config('app.actor_id', n_actor_id::TEXT, TRUE);
    END IF;
END;
$$;

-- 9.3. Единообразное обезличивание и хэширование (SHA-256) чувствительных данных
CREATE OR REPLACE FUNCTION audit.mask_sensitive_row(p_table TEXT, p_row JSONB)
RETURNS JSONB
LANGUAGE plpgsql
IMMUTABLE
AS $$
BEGIN
    IF p_table = 'app_employees' THEN
        IF p_row ? 'email' THEN
            p_row := jsonb_set(p_row, '{email}', to_jsonb(regexp_replace(p_row->>'email', '(^.{2}).*(@.*$)', '\1***\2')));
        END IF;
        IF p_row ? 'birth_date' THEN
            p_row := jsonb_set(p_row, '{birth_date}', '"****-**-**"'::JSONB);
        END IF;
    ELSIF p_table = 'app_salaries' THEN
        IF p_row ? 'base_salary' THEN
            p_row := jsonb_set(p_row, '{base_salary}', to_jsonb('sha256:' || encode(sha256((p_row->>'base_salary')::BYTEA), 'hex')));
        END IF;
    ELSIF p_table = 'app_documents' THEN
        IF p_row ? 'doc_data_encrypted' THEN
            p_row := jsonb_set(p_row, '{doc_data_encrypted}', to_jsonb('sha256:' || encode(sha256((p_row->>'doc_data_encrypted')::BYTEA), 'hex')));
        END IF;
    END IF;
    RETURN p_row;
END;
$$;

-- 9.4. Аудит доступа к чувствительным таблицам
CREATE OR REPLACE FUNCTION audit.log_sensitive_access()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
DECLARE
    v_row_id BIGINT;
    v_username TEXT;
    v_row JSONB;
BEGIN
    v_row := to_jsonb(COALESCE(NEW, OLD));
    v_row_id := COALESCE((v_row ->> 'id')::BIGINT, (v_row ->> 'employee_id')::BIGINT);
    v_username := COALESCE(NULLIF(current_setting('app.current_username', TRUE), ''), SESSION_USER);

    INSERT INTO audit.audit_sensitive_access_log (table_name, operation, row_id, username, event_time)
    VALUES (TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP, v_row_id, v_username, now());

    RETURN COALESCE(NEW, OLD);
END;
$$;

-- 9.5. Аудит подключений пользователей
CREATE OR REPLACE FUNCTION audit.log_login(p_username TEXT DEFAULT NULL, p_client_ip INET DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
BEGIN
    INSERT INTO audit.audit_login_log (username, client_ip, login_time)
    VALUES (COALESCE(NULLIF(p_username, ''), SESSION_USER), COALESCE(p_client_ip, inet_client_addr()), now());
END;
$$;

-- 9.6. История изменений (UPDATE/DELETE) с обезличиванием ПДн и хэшированием окладов
CREATE OR REPLACE FUNCTION audit.log_row_changes()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, public, pg_catalog
AS $$
DECLARE
    v_user TEXT;
    v_old JSONB;
    v_new JSONB;
    v_rec_id TEXT;
    v_seg_id INT;
BEGIN
    v_user := COALESCE(NULLIF(current_setting('app.current_username', TRUE), ''), SESSION_USER);
    v_old := audit.mask_sensitive_row(TG_TABLE_NAME, to_jsonb(OLD));
    v_new := CASE WHEN TG_OP = 'UPDATE' THEN audit.mask_sensitive_row(TG_TABLE_NAME, to_jsonb(NEW)) ELSE NULL END;
    v_rec_id := COALESCE(to_jsonb(OLD)->>'id', 'unknown');
    v_seg_id := (to_jsonb(OLD)->>'segment_id')::INT;

    INSERT INTO audit.row_change_log (table_name, operation, record_id, changed_by, segment_id, old_data, new_data)
    VALUES (TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, TG_OP, v_rec_id, v_user, v_seg_id, v_old, v_new);

    RETURN COALESCE(NEW, OLD);
END;
$$;

-- 9.7. Атомарное архивирование логов аудита
CREATE OR REPLACE FUNCTION audit.backup_audit_logs(days_interval INT)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
DECLARE
    v_moved_count INT;
BEGIN
    IF days_interval IS NULL OR days_interval < 0 THEN
        RAISE EXCEPTION 'Интервал в днях должен быть неотрицательным числом';
    END IF;

    WITH moved_rows AS (
        DELETE FROM audit.row_change_log
        WHERE changed_at < (now() - make_interval(days => days_interval))
        RETURNING id, changed_at, table_name, operation, record_id, changed_by, segment_id, old_data, new_data
    )
    INSERT INTO audit.row_change_log_archive (
        id, changed_at, table_name, operation, record_id, changed_by, segment_id, old_data, new_data, archived_at
    )
    SELECT id, changed_at, table_name, operation, record_id, changed_by, segment_id, old_data, new_data, now()
    FROM moved_rows;

    GET DIAGNOSTICS v_moved_count = ROW_COUNT;
    RETURN v_moved_count;
END;
$$;

-- 9.8. Атомарный приём нового сотрудника (владелец func_owner без BYPASSRLS -> подчиняется FORCE RLS)
CREATE OR REPLACE FUNCTION app.add_employee(
    n_name VARCHAR(100),
    n_surname VARCHAR(100),
    n_email VARCHAR(255),
    n_birth_date DATE,
    n_department_id INT,
    n_position_id INT,
    n_base_salary NUMERIC(12,2),
    n_contract_type VARCHAR(50),
    n_doc_type VARCHAR(50),
    n_doc_data TEXT,
    n_crypto_key TEXT DEFAULT 'secret_key',
    n_start_date DATE DEFAULT CURRENT_DATE,
    n_end_date DATE DEFAULT NULL,
    n_patronymic VARCHAR(100) DEFAULT NULL,
    n_effective_from DATE DEFAULT CURRENT_DATE,
    n_role_id INT DEFAULT NULL,
    n_granted_at TIMESTAMPTZ DEFAULT NULL,
    n_expires_at TIMESTAMPTZ DEFAULT NULL,
    n_segment_id INT DEFAULT NULL
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, audit, ref, public, pg_catalog
AS $$
DECLARE
    n_emp_id INT;
    v_seg_id INT;
    v_caller TEXT := COALESCE(NULLIF(current_setting('role', TRUE), 'none'), SESSION_USER);
    params JSONB;
BEGIN
    v_seg_id := COALESCE(n_segment_id, app.current_segment_id(), 1);

    params := audit.mask_sensitive_row(
        'app_employees',
        jsonb_build_object(
            'name', n_name, 'surname', n_surname, 'patronymic', n_patronymic,
            'email', n_email, 'birth_date', n_birth_date,
            'department_id', n_department_id, 'position_id', n_position_id,
            'segment_id', v_seg_id,
            'base_salary', 'sha256:' || encode(sha256(COALESCE(n_base_salary::TEXT, '')::BYTEA), 'hex'),
            'contract_type', n_contract_type, 'start_date', n_start_date, 'end_date', n_end_date,
            'doc_type', n_doc_type, 'role_id', n_role_id
        )
    );

    IF n_email NOT LIKE '%_@__%.__%' THEN
        RAISE EXCEPTION 'Некорректный формат email: %', n_email;
    END IF;
    IF n_birth_date > (CURRENT_DATE - INTERVAL '18 years') THEN
        RAISE EXCEPTION 'Возраст сотрудника должен быть больше 18 лет';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ref.ref_departments WHERE id = n_department_id) THEN
        RAISE EXCEPTION 'Департамент с ID % не существует', n_department_id;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ref.ref_position WHERE id = n_position_id) THEN
        RAISE EXCEPTION 'Должность с ID % не существует', n_position_id;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ref.ref_segments WHERE id = v_seg_id) THEN
        RAISE EXCEPTION 'Филиал с ID % не существует', v_seg_id;
    END IF;
    IF n_base_salary <= 0 THEN
        RAISE EXCEPTION 'Зарплата должна быть строго положительной (передано: %)', n_base_salary;
    END IF;
    IF n_end_date IS NOT NULL AND n_end_date < n_start_date THEN
        RAISE EXCEPTION 'Дата окончания договора (%) не может быть раньше даты начала (%)', n_end_date, n_start_date;
    END IF;
    IF n_effective_from > CURRENT_DATE THEN
        RAISE EXCEPTION 'Дата назначения оклада не может быть в будущем: %', n_effective_from;
    END IF;
    IF n_granted_at IS NOT NULL AND n_granted_at > now() THEN
        RAISE EXCEPTION 'Дата выдачи прав не может быть в будущем: %', n_granted_at;
    END IF;
    IF n_expires_at IS NOT NULL AND n_expires_at <= COALESCE(n_granted_at, now()) THEN
        RAISE EXCEPTION 'Дата окончания прав (%) должна быть позже даты их выдачи', n_expires_at;
    END IF;

    INSERT INTO app.app_employees (name, surname, patronymic, email, birth_date, department_id, position_id, segment_id)
    VALUES (n_name, n_surname, n_patronymic, n_email, n_birth_date, n_department_id, n_position_id, v_seg_id)
    RETURNING id INTO n_emp_id;

    INSERT INTO app.app_salaries (employee_id, base_salary, effective_from, segment_id)
    VALUES (n_emp_id, n_base_salary, n_effective_from, v_seg_id);

    INSERT INTO app.app_employee_contracts (employee_id, start_date, end_date, contract_type, segment_id)
    VALUES (n_emp_id, n_start_date, n_end_date, n_contract_type, v_seg_id);

    INSERT INTO app.app_documents (employee_id, doc_type, doc_data_encrypted, segment_id)
    VALUES (n_emp_id, n_doc_type, pgp_sym_encrypt(n_doc_data, n_crypto_key), v_seg_id);

    IF n_role_id IS NOT NULL THEN
        INSERT INTO app.app_employee_access_roles (employee_id, role_id, granted_at, expires_at, segment_id)
        VALUES (n_emp_id, n_role_id, COALESCE(n_granted_at, now()), n_expires_at, v_seg_id);
    END IF;

    INSERT INTO audit.function_calls (function_name, caller_role, input_params, success)
    VALUES ('app.add_employee', v_caller, params, TRUE);

    RETURN n_emp_id;
EXCEPTION
    WHEN OTHERS THEN
        INSERT INTO audit.function_calls (function_name, caller_role, input_params, success, error_message)
        VALUES ('app.add_employee', v_caller, params, FALSE, SQLERRM);
        RAISE WARNING 'Ошибка при добавлении сотрудника: %', SQLERRM;
        RETURN NULL;
END;
$$;

ALTER FUNCTION app.add_employee(
    VARCHAR, VARCHAR, VARCHAR, DATE, INT, INT, NUMERIC, VARCHAR, VARCHAR, TEXT,
    TEXT, DATE, DATE, VARCHAR, DATE, INT, TIMESTAMPTZ, TIMESTAMPTZ, INT
) OWNER TO func_owner;

-- 9.9. Контролируемое изменение оклада (владелец func_owner без BYPASSRLS -> подчиняется FORCE RLS)
CREATE OR REPLACE FUNCTION app.update_salary(n_employee_id INT, n_new_salary NUMERIC(12,2))
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, audit, pg_catalog
AS $$
DECLARE
    v_caller TEXT := COALESCE(NULLIF(current_setting('role', TRUE), 'none'), SESSION_USER);
    params JSONB;
BEGIN
    params := jsonb_build_object(
        'employee_id', n_employee_id,
        'new_salary', 'sha256:' || encode(sha256(COALESCE(n_new_salary::TEXT, '')::BYTEA), 'hex')
    );

    IF n_new_salary <= 0 THEN
        RAISE EXCEPTION 'Размер оклада должен быть строго больше 0 (передано: %)', n_new_salary;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM app.app_employees WHERE id = n_employee_id) THEN
        RAISE EXCEPTION 'Сотрудник с идентификатором % не найден или недоступен в текущем сегменте', n_employee_id;
    END IF;

    UPDATE app.app_salaries
    SET base_salary = n_new_salary, effective_from = CURRENT_DATE
    WHERE employee_id = n_employee_id;

    INSERT INTO audit.function_calls (function_name, caller_role, input_params, success)
    VALUES ('app.update_salary', v_caller, params, TRUE);
EXCEPTION
    WHEN OTHERS THEN
        INSERT INTO audit.function_calls (function_name, caller_role, input_params, success, error_message)
        VALUES ('app.update_salary', v_caller, params, FALSE, SQLERRM);
        RAISE WARNING 'Ошибка выполнения: %', SQLERRM;
        RETURN;
END;
$$;

ALTER FUNCTION app.update_salary(INT, NUMERIC) OWNER TO func_owner;

-- 9.10. Запрос временной привилегии (Just-In-Time Access)
CREATE OR REPLACE FUNCTION app.request_temp_privilege(operation_name TEXT, duration_min INT)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, audit, pg_catalog
AS $$
DECLARE
    v_caller TEXT := COALESCE(NULLIF(current_setting('role', TRUE), 'none'), SESSION_USER);
    v_expires_at TIMESTAMPTZ;
BEGIN
    IF NOT pg_has_role(v_caller, 'app_writer', 'MEMBER') THEN
        RAISE EXCEPTION 'Роль % не имеет права запрашивать временные привилегии', v_caller;
    END IF;
    IF operation_name IS NULL OR operation_name NOT IN ('DELETE_EMPLOYEE') THEN
        RAISE EXCEPTION 'Недопустимая операция для временного доступа: %', COALESCE(operation_name, 'NULL');
    END IF;
    IF duration_min IS NULL OR duration_min < 1 OR duration_min > 60 THEN
        RAISE EXCEPTION 'Длительность привилегии должна быть от 1 до 60 минут';
    END IF;

    v_expires_at := clock_timestamp() + make_interval(mins => duration_min);

    INSERT INTO audit.temp_access_log (request_time, caller_role, operation, expires_at)
    VALUES (clock_timestamp(), v_caller, operation_name, v_expires_at);

    PERFORM set_config('app.temp_privilege_op', operation_name, FALSE);
    PERFORM set_config('app.temp_privilege_until', v_expires_at::TEXT, FALSE);

    RETURN v_expires_at;
END;
$$;

-- 9.11. Триггерная функция проверки активности временной привилегии (TTL)
CREATE OR REPLACE FUNCTION app.check_temp_delete_privilege()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_op TEXT := NULLIF(current_setting('app.temp_privilege_op', TRUE), '');
    v_until_raw TEXT := NULLIF(current_setting('app.temp_privilege_until', TRUE), '');
    v_until TIMESTAMPTZ;
BEGIN
    IF v_op IS DISTINCT FROM 'DELETE_EMPLOYEE' OR v_until_raw IS NULL THEN
        RAISE EXCEPTION 'Операция DELETE заблокирована: не запрошена временная привилегия DELETE_EMPLOYEE';
    END IF;

    v_until := v_until_raw::TIMESTAMPTZ;
    IF clock_timestamp() > v_until THEN
        RAISE EXCEPTION 'Срок действия временной привилегии истёк в %', v_until;
    END IF;

    RETURN OLD;
END;
$$;

-- 10. Привязка триггеров (JIT-контроль + аудит доступа + история изменений)
CREATE TRIGGER trg_01_check_jit_delete
BEFORE DELETE ON app.app_employees
FOR EACH ROW EXECUTE FUNCTION app.check_temp_delete_privilege();

CREATE TRIGGER trg_audit_employees
AFTER INSERT OR UPDATE OR DELETE ON app.app_employees
FOR EACH ROW EXECUTE FUNCTION audit.log_sensitive_access();

CREATE TRIGGER trg_audit_salaries
AFTER INSERT OR UPDATE OR DELETE ON app.app_salaries
FOR EACH ROW EXECUTE FUNCTION audit.log_sensitive_access();

CREATE TRIGGER trg_audit_documents
AFTER INSERT OR UPDATE OR DELETE ON app.app_documents
FOR EACH ROW EXECUTE FUNCTION audit.log_sensitive_access();

CREATE TRIGGER trg_audit_contracts
AFTER INSERT OR UPDATE OR DELETE ON app.app_employee_contracts
FOR EACH ROW EXECUTE FUNCTION audit.log_sensitive_access();

CREATE TRIGGER trg_audit_access_roles
AFTER INSERT OR UPDATE OR DELETE ON app.app_employee_access_roles
FOR EACH ROW EXECUTE FUNCTION audit.log_sensitive_access();

CREATE TRIGGER trg_row_change_employees
AFTER UPDATE OR DELETE ON app.app_employees
FOR EACH ROW EXECUTE FUNCTION audit.log_row_changes();

CREATE TRIGGER trg_row_change_salaries
AFTER UPDATE OR DELETE ON app.app_salaries
FOR EACH ROW EXECUTE FUNCTION audit.log_row_changes();

CREATE TRIGGER trg_row_change_documents
AFTER UPDATE OR DELETE ON app.app_documents
FOR EACH ROW EXECUTE FUNCTION audit.log_row_changes();

-- 11. Включение принудительного FORCE RLS и политик сегментации по филиалам
ALTER TABLE app.app_employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.app_employees FORCE ROW LEVEL SECURITY;
ALTER TABLE app.app_salaries ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.app_salaries FORCE ROW LEVEL SECURITY;
ALTER TABLE app.app_employee_contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.app_employee_contracts FORCE ROW LEVEL SECURITY;
ALTER TABLE app.app_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.app_documents FORCE ROW LEVEL SECURITY;
ALTER TABLE app.app_employee_access_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.app_employee_access_roles FORCE ROW LEVEL SECURITY;

CREATE POLICY employee_auditor_select ON app.app_employees FOR SELECT TO auditor USING (TRUE);
CREATE POLICY employee_select ON app.app_employees FOR SELECT USING (segment_id = app.current_segment_id());
CREATE POLICY employee_insert ON app.app_employees FOR INSERT WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY employee_update ON app.app_employees FOR UPDATE USING (segment_id = app.current_segment_id()) WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY employee_delete ON app.app_employees FOR DELETE USING (segment_id = app.current_segment_id());

CREATE POLICY salaries_auditor_select ON app.app_salaries FOR SELECT TO auditor USING (TRUE);
CREATE POLICY salaries_select ON app.app_salaries FOR SELECT USING (segment_id = app.current_segment_id());
CREATE POLICY salaries_insert ON app.app_salaries FOR INSERT WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY salaries_update ON app.app_salaries FOR UPDATE USING (segment_id = app.current_segment_id()) WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY salaries_delete ON app.app_salaries FOR DELETE USING (segment_id = app.current_segment_id());

CREATE POLICY contracts_auditor_select ON app.app_employee_contracts FOR SELECT TO auditor USING (TRUE);
CREATE POLICY contracts_select ON app.app_employee_contracts FOR SELECT USING (segment_id = app.current_segment_id());
CREATE POLICY contracts_insert ON app.app_employee_contracts FOR INSERT WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY contracts_update ON app.app_employee_contracts FOR UPDATE USING (segment_id = app.current_segment_id()) WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY contracts_delete ON app.app_employee_contracts FOR DELETE USING (segment_id = app.current_segment_id());

CREATE POLICY documents_auditor_select ON app.app_documents FOR SELECT TO auditor USING (TRUE);
CREATE POLICY documents_select ON app.app_documents FOR SELECT USING (segment_id = app.current_segment_id());
CREATE POLICY documents_insert ON app.app_documents FOR INSERT WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY documents_update ON app.app_documents FOR UPDATE USING (segment_id = app.current_segment_id()) WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY documents_delete ON app.app_documents FOR DELETE USING (segment_id = app.current_segment_id());

CREATE POLICY ear_auditor_select ON app.app_employee_access_roles FOR SELECT TO auditor USING (TRUE);
CREATE POLICY ear_select ON app.app_employee_access_roles FOR SELECT USING (segment_id = app.current_segment_id());
CREATE POLICY ear_insert ON app.app_employee_access_roles FOR INSERT WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY ear_update ON app.app_employee_access_roles FOR UPDATE USING (segment_id = app.current_segment_id()) WITH CHECK (segment_id = app.current_segment_id());
CREATE POLICY ear_delete ON app.app_employee_access_roles FOR DELETE USING (segment_id = app.current_segment_id());

-- 12. Безопасные представления (VIEW)
CREATE OR REPLACE VIEW app.v_employees_work
WITH (security_invoker = true) AS
SELECT id, name, surname, patronymic, email, department_id, position_id, segment_id
FROM app.app_employees
WHERE department_id <> 8 AND email LIKE '%@corp.ru'
WITH CASCADED CHECK OPTION;

COMMENT ON VIEW app.v_employees_work IS 'Безопасное обновляемое представление сотрудников';

CREATE OR REPLACE VIEW app.v_department_salary_stats
WITH (security_barrier = true) AS
SELECT seg.code AS segment_code, d.id AS department_id, d.name AS department_name,
       COUNT(e.id) AS employee_count,
       SUM(s.base_salary) AS total_salary,
       ROUND(AVG(s.base_salary), 2) AS avg_salary
FROM app.app_employees e
JOIN app.app_salaries s ON s.employee_id = e.id
JOIN ref.ref_departments d ON d.id = e.department_id
JOIN ref.ref_segments seg ON seg.id = e.segment_id
WHERE current_user = 'auditor' OR e.segment_id = app.current_segment_id()
GROUP BY seg.code, d.id, d.name;

COMMENT ON VIEW app.v_department_salary_stats IS 'SECURITY BARRIER представление сводных агрегатов по окладам';

-- 13. Разграничение привилегий, запрет PUBLIC и DEFAULT PRIVILEGES
DO $$
BEGIN
    EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO app_reader, app_writer, app_owner, auditor, ddl_admin, dml_admin, security_admin, svc_hr_msk, svc_hr_spb, svc_hr_nsk',
        current_database()
    );
END $$;

REVOKE ALL ON SCHEMA app, ref, audit, stg, public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA app, ref, audit, stg FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA app, ref, audit, stg FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app, ref, audit, stg FROM PUBLIC;

-- Уровень схем
GRANT USAGE ON SCHEMA app, ref TO app_reader, app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT USAGE ON SCHEMA audit, app, ref TO auditor;
GRANT USAGE ON SCHEMA app, ref, audit, stg TO ddl_admin, dml_admin, security_admin;
GRANT USAGE, CREATE ON SCHEMA app TO app_owner;
GRANT CREATE ON SCHEMA app, ref, audit, stg TO ddl_admin;
GRANT USAGE ON SCHEMA app, ref, audit TO func_owner;

-- Уровень таблиц и представлений
GRANT SELECT ON ALL TABLES IN SCHEMA ref TO app_owner, app_reader, app_writer, auditor, ddl_admin, func_owner, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA ref TO dml_admin;
REVOKE SELECT ON ref.role_segments FROM app_reader, app_writer, app_owner, svc_hr_msk, svc_hr_spb, svc_hr_nsk;

GRANT SELECT ON ALL TABLES IN SCHEMA app TO app_reader, auditor, ddl_admin;
GRANT SELECT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA app TO app_owner, dml_admin;
REVOKE UPDATE (base_salary) ON app.app_salaries FROM app_owner, dml_admin;

GRANT SELECT, UPDATE, DELETE ON app.app_employees TO app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT SELECT, UPDATE (employee_id, effective_from) ON app.app_salaries TO app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.app_employee_contracts, app.app_documents, app.app_employee_access_roles TO app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;

GRANT SELECT ON app.v_employees_work, app.v_department_salary_stats TO app_reader, app_writer, auditor, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT INSERT, UPDATE ON app.v_employees_work TO app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;

GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA app TO func_owner;
GRANT INSERT ON audit.function_calls TO func_owner;

GRANT SELECT ON ALL TABLES IN SCHEMA stg TO ddl_admin;
GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA stg TO dml_admin;

GRANT SELECT ON ALL TABLES IN SCHEMA audit TO auditor;

-- Уровень последовательностей
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA app TO app_owner, app_reader, app_writer, ddl_admin, func_owner, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA app, ref, stg TO dml_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ref, stg TO ddl_admin;

-- Уровень функций (EXECUTE)
GRANT EXECUTE ON FUNCTION app.current_segment_id() TO app_owner, app_reader, app_writer, auditor, ddl_admin, dml_admin, security_admin, func_owner, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION app.set_session_ctx(INT, INT) TO app_reader, app_writer, app_owner, dml_admin, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION app.add_employee(VARCHAR, VARCHAR, VARCHAR, DATE, INT, INT, NUMERIC, VARCHAR, VARCHAR, TEXT, TEXT, DATE, DATE, VARCHAR, DATE, INT, TIMESTAMPTZ, TIMESTAMPTZ, INT) TO app_writer, app_owner, dml_admin, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION app.update_salary(INT, NUMERIC) TO app_writer, app_owner, dml_admin, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION app.request_temp_privilege(TEXT, INT) TO app_writer, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION audit.backup_audit_logs(INT) TO auditor, security_admin;
GRANT EXECUTE ON FUNCTION audit.log_login(TEXT, INET) TO app_reader, app_writer, app_owner, auditor, ddl_admin, dml_admin, security_admin, svc_hr_msk, svc_hr_spb, svc_hr_nsk;
GRANT EXECUTE ON FUNCTION audit.mask_sensitive_row(TEXT, JSONB) TO func_owner, auditor;

-- Default Privileges
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app GRANT SELECT ON TABLES TO app_reader, auditor;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app GRANT USAGE, SELECT ON SEQUENCES TO app_writer, app_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO dml_admin;

ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT ON TABLES TO app_reader, auditor;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA app GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT SELECT ON TABLES TO app_owner, app_reader, app_writer, auditor;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA ref GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON TABLES TO dml_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA stg GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON TABLES TO dml_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE ddl_admin IN SCHEMA audit GRANT SELECT ON TABLES TO auditor;

ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, audit, stg REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, audit, stg REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA app, ref, audit, stg REVOKE ALL ON FUNCTIONS FROM PUBLIC;

COMMIT;
