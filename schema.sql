-- psql -U postgres -c "create database refuerzo" && psql -U postgres -d refuerzo -f schema.sql
create table users(
  id text primary key,
  name text not null,
  role text not null check (role in ('estudiante','docente','administrador')),
  pin_hash text not null,
  created_at timestamptz default now()
);
create unique index users_name_idx on users(lower(name)) where role <> 'estudiante';

create table courses(
  id text primary key,
  teacher_id text not null references users(id),
  name text not null,
  grade text,
  code text not null unique,
  deleted integer default 0,
  srv_at timestamptz default now()
);

create table enrollments(
  course_id text references courses(id),
  student_id text references users(id),
  joined_at timestamptz default now(),
  primary key (course_id, student_id)
);

create table contents(
  id text primary key,
  course_id text not null references courses(id),
  subject text not null,
  title text not null,
  body text,
  deleted integer default 0,
  srv_at timestamptz default now()
);

create table exercises(
  id text primary key,
  course_id text not null references courses(id),
  subject text not null,
  question text not null,
  options text not null,      -- JSON: ["a","b","c"]
  answer integer not null,    -- índice de la opción correcta
  deleted integer default 0,
  srv_at timestamptz default now()
);

create table practices(
  id text primary key,
  course_id text not null references courses(id),
  student_id text not null references users(id),
  subject text not null,
  score integer not null,
  total integer not null,
  created_at text,
  srv_at timestamptz default now()
);

create table activations(
  code text primary key,
  user_id text not null references users(id),
  created_at timestamptz default now(),
  used_at timestamptz
);

alter table contents add column file_id text;
alter table contents add column file_name text;
create table files(
  id text primary key,
  course_id text not null references courses(id),
  name text not null,
  size integer,
  created_at timestamptz default now()
);
