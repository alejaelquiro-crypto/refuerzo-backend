-- OPCIONAL: borra estudiantes que quedaron SIN QR y SIN actividad por errores anteriores.
-- (Ya no es obligatorio: en la app aparecen como "pendientes" y se les puede generar un QR.)
delete from enrollments where student_id in (
  select id from users where role='estudiante'
    and not exists (select 1 from activations a where a.user_id = users.id)
    and not exists (select 1 from practices p where p.student_id = users.id));
delete from users where role='estudiante'
  and not exists (select 1 from activations a where a.user_id = users.id)
  and not exists (select 1 from practices p where p.student_id = users.id);
