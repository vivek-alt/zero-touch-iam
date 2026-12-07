-- Phase 1b — HR-sourced identity attributes (Enterprise User extension seed).
-- employee_number links an HR record to a directory account; department drives birthright access.

ALTER TABLE users ADD COLUMN employee_number VARCHAR(64);
ALTER TABLE users ADD COLUMN department VARCHAR(120);

CREATE UNIQUE INDEX ux_users_employee_number ON users (employee_number);
