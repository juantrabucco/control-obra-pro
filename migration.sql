-- ============================================
-- CONTROL DE OBRA — MIGRACIÓN SUPABASE
-- Multi-usuario, multi-obra, colaboradores
-- ============================================

-- 1. PROFILES
create table if not exists profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  nombre text,
  email text,
  avatar_url text,
  created_at timestamptz default now()
);

-- Trigger: crear perfil automáticamente al registrarse
create or replace function handle_new_user()
returns trigger language plpgsql security definer as $$
begin
  insert into profiles (id, email, nombre, avatar_url)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email,'@',1)),
    new.raw_user_meta_data->>'avatar_url'
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function handle_new_user();

-- 2. OBRAS
create table if not exists obras (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users(id) on delete cascade not null,
  nombre text not null,
  ubicacion text,
  fecha_inicio date,
  fecha_fin_estimada date,
  estado text default 'activa' check (estado in ('activa','finalizada')),
  created_at timestamptz default now()
);

-- 3. OBRA_COLABORADORES
create table if not exists obra_colaboradores (
  id uuid primary key default gen_random_uuid(),
  obra_id uuid references obras(id) on delete cascade not null,
  user_id uuid references auth.users(id) on delete cascade not null,
  rol text default 'editor' check (rol in ('viewer','editor','admin')),
  invited_at timestamptz default now(),
  unique(obra_id, user_id)
);

-- 4. RUBROS
create table if not exists rubros (
  id uuid primary key default gen_random_uuid(),
  obra_id uuid references obras(id) on delete cascade not null,
  concepto text not null,
  presupuesto numeric not null default 0,
  avance numeric not null default 0 check (avance >= 0 and avance <= 100),
  fecha_fin_estimada date,
  orden int default 0,
  updated_at timestamptz default now()
);

-- 5. REGISTROS_AVANCE
create table if not exists registros_avance (
  id uuid primary key default gen_random_uuid(),
  rubro_id uuid references rubros(id) on delete cascade not null,
  user_id uuid references auth.users(id) on delete set null,
  avance_anterior numeric,
  avance_nuevo numeric,
  ejecutado numeric,
  notas text,
  registrado_en timestamptz default now()
);

-- ============================================
-- ROW LEVEL SECURITY
-- ============================================

alter table profiles enable row level security;
alter table obras enable row level security;
alter table obra_colaboradores enable row level security;
alter table rubros enable row level security;
alter table registros_avance enable row level security;

-- profiles: cada usuario ve/edita solo su perfil
create policy "profiles_select_own" on profiles for select using (auth.uid() = id);
create policy "profiles_update_own" on profiles for update using (auth.uid() = id);

-- obras: owner o colaborador puede ver; solo owner puede insertar/borrar
create policy "obras_select" on obras for select using (
  auth.uid() = owner_id or
  exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid())
);
create policy "obras_insert" on obras for insert with check (auth.uid() = owner_id);
create policy "obras_update" on obras for update using (
  auth.uid() = owner_id or
  exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid() and rol in ('editor','admin'))
);
create policy "obras_delete" on obras for delete using (auth.uid() = owner_id);

-- colaboradores: owner ve todos, colaborador se ve a si mismo
create policy "colab_select" on obra_colaboradores for select using (
  exists (select 1 from obras where id = obra_id and owner_id = auth.uid()) or
  user_id = auth.uid()
);
create policy "colab_insert" on obra_colaboradores for insert with check (
  exists (select 1 from obras where id = obra_id and owner_id = auth.uid()) or
  exists (select 1 from obra_colaboradores where obra_id = obra_colaboradores.obra_id and user_id = auth.uid() and rol = 'admin')
);
create policy "colab_delete" on obra_colaboradores for delete using (
  exists (select 1 from obras where id = obra_id and owner_id = auth.uid())
);

-- rubros: acceso via obra
create policy "rubros_select" on rubros for select using (
  exists (
    select 1 from obras where id = rubros.obra_id and (
      owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid())
    )
  )
);
create policy "rubros_insert" on rubros for insert with check (
  exists (
    select 1 from obras where id = rubros.obra_id and (
      owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid() and rol in ('editor','admin'))
    )
  )
);
create policy "rubros_update" on rubros for update using (
  exists (
    select 1 from obras where id = rubros.obra_id and (
      owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid() and rol in ('editor','admin'))
    )
  )
);
create policy "rubros_delete" on rubros for delete using (
  exists (
    select 1 from obras where id = rubros.obra_id and (
      owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = obras.id and user_id = auth.uid() and rol in ('editor','admin'))
    )
  )
);

-- registros_avance: acceso via rubro → obra
create policy "registros_select" on registros_avance for select using (
  exists (
    select 1 from rubros r
    join obras o on o.id = r.obra_id
    where r.id = registros_avance.rubro_id and (
      o.owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = o.id and user_id = auth.uid())
    )
  )
);
create policy "registros_insert" on registros_avance for insert with check (
  exists (
    select 1 from rubros r
    join obras o on o.id = r.obra_id
    where r.id = registros_avance.rubro_id and (
      o.owner_id = auth.uid() or
      exists (select 1 from obra_colaboradores where obra_id = o.id and user_id = auth.uid() and rol in ('editor','admin'))
    )
  )
);

-- ============================================
-- INDEXES para performance de RLS
-- ============================================
create index if not exists idx_obras_owner on obras(owner_id);
create index if not exists idx_colab_obra on obra_colaboradores(obra_id);
create index if not exists idx_colab_user on obra_colaboradores(user_id);
create index if not exists idx_rubros_obra on rubros(obra_id);
create index if not exists idx_registros_rubro on registros_avance(rubro_id);
