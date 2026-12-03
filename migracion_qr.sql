-- Si ya creaste la base con el schema anterior, ejecuta esto una vez:
-- psql -d refuerzo -f migracion_qr.sql
drop index if exists users_name_idx;
create unique index users_name_idx on users(lower(name)) where role <> 'estudiante';
create table if not exists activations(
  code text primary key,
  user_id text not null references users(id),
  created_at timestamptz default now(),
  used_at timestamptz
);
