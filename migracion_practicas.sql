-- Ejecuta esto UNA vez en Neon (SQL Editor) antes de usar la versión con prácticas.
create table if not exists quizzes(
  id text primary key,
  course_id text not null references courses(id),
  subject text not null,
  title text not null,
  level text,
  deleted integer default 0,
  srv_at timestamptz default now()
);
alter table exercises add column if not exists quiz_id text;
alter table exercises add column if not exists kind text default 'choice';
alter table exercises add column if not exists answer_text text;
alter table exercises add column if not exists hint text;
alter table exercises add column if not exists pos integer default 0;
alter table practices add column if not exists quiz_id text;
