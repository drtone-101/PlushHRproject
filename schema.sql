-- Plush Studios HR Attendance — Neon schema (idempotent)
create table if not exists docs (
  store text not null,
  key text not null,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  primary key (store, key)
);
create index if not exists docs_attendance_emp on docs ((data->>'employee_id')) where store = 'attendance_record';
create table if not exists photos (
  photo_id text primary key,
  mime text not null,
  data bytea not null,
  created_at timestamptz not null default now()
);
create table if not exists login_attempts (
  key text primary key,
  count int not null default 0,
  window_start timestamptz not null default now()
);
