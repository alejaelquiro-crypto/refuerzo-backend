-- Si ya tenías la base creada, ejecuta esto una vez:
-- psql -d refuerzo -f migracion_archivos.sql
alter table contents add column if not exists file_id text;
alter table contents add column if not exists file_name text;
create table if not exists files(
  id text primary key,
  course_id text not null references courses(id),
  name text not null,
  size integer,
  created_at timestamptz default now()
);
