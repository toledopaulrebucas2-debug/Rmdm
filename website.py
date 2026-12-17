import logging
import os
from datetime import datetime, timedelta
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import (
    BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, LargeBinary,
    UniqueConstraint, Index, select, func, desc,
)
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("website")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    discord_client_id: str = ""
    discord_client_secret: str = ""
    discord_redirect_uri: str = ""

    database_url: str = ""
    fernet_key: str = ""
    admin_dash_token: str = "change-me"

    @field_validator("fernet_key", mode="before")
    @classmethod
    def _v(cls, v):
        return v or ""


settings = Settings()


def utcnow() -> datetime:
    return datetime.utcnow()


# ─────────── crypto ───────────

_fernet: Fernet | None = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        raw = (settings.fernet_key or "").strip()
        if not raw or len(raw) != 44:
            raise RuntimeError("FERNET_KEY must be a valid 44-char key — same as bot's")
        _fernet = Fernet(raw.encode())
    return _fernet


def encrypt(p: str) -> bytes:
    return _get_fernet().encrypt(p.encode())


# ─────────── models ───────────

PK = BigInteger().with_variant(Integer, "sqlite")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    discord_id: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    access_token_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    refresh_token_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scopes: Mapped[str | None] = mapped_column(Text, nullable=True)
    authenticated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    plan_id: Mapped[int | None] = mapped_column(ForeignKey("plans.id"), nullable=True)


class Plan(Base):
    __tablename__ = "plans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    quota: Mapped[int] = mapped_column(Integer, nullable=False)
    role_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    color: Mapped[int] = mapped_column(Integer, default=0x2ECC71)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Network(Base):
    __tablename__ = "networks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    owner_discord_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NetworkGuild(Base):
    __tablename__ = "network_guilds"
    __table_args__ = (UniqueConstraint("network_id", "guild_id", name="uq_network_guild"),)
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    guild_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ServerConsent(Base):
    __tablename__ = "server_consents"
    __table_args__ = (UniqueConstraint("user_id", "network_id", name="uq_user_network_consent"),)
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"), nullable=False, index=True)
    auth_guild_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    consented_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class JoinOperation(Base):
    __tablename__ = "join_operations"
    __table_args__ = (Index("ix_join_guild_time", "guild_id", "created_at"),)
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    guild_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    guild_name: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_discord_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OAuthState(Base):
    __tablename__ = "oauth_states"
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    state: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    discord_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    guild_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    consumed: Mapped[bool] = mapped_column(Boolean, default=False)


class PendingJoin(Base):
    __tablename__ = "pending_joins"
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    guild_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), default="auth")
    processed: Mapped[bool] = mapped_column(Boolean, default=False)
    result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(PK, primary_key=True, autoincrement=True)
    actor_discord_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_discord_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    guild_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


# ─────────── db ───────────

engine = create_async_engine(settings.database_url, echo=False, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


def session_scope() -> AsyncSession:
    return SessionLocal()


# ─────────── oauth helpers ───────────

OAUTH_TOKEN = "https://discord.com/api/oauth2/token"
API_ME = "https://discord.com/api/v10/users/@me"


async def exchange_code(code: str) -> dict:
    data = {
        "client_id": settings.discord_client_id,
        "client_secret": settings.discord_client_secret,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.discord_redirect_uri,
    }
    async with httpx.AsyncClient(timeout=15.0) as c:
        r = await c.post(OAUTH_TOKEN, data=data,
                         headers={"Content-Type": "application/x-www-form-urlencoded"})
    if r.status_code != 200:
        raise HTTPException(400, f"token exchange failed: {r.text[:200]}")
    return r.json()


async def fetch_me(access_token: str) -> dict:
    async with httpx.AsyncClient(timeout=10.0) as c:
        r = await c.get(API_ME, headers={"Authorization": f"Bearer {access_token}"})
    if r.status_code != 200:
        raise HTTPException(400, f"fetch me failed: {r.text[:200]}")
    return r.json()


async def networks_for_guild(s: AsyncSession, guild_id: int) -> list[Network]:
    ids = (await s.scalars(select(NetworkGuild.network_id).where(
        NetworkGuild.guild_id == guild_id))).all()
    if not ids:
        return []
    return list((await s.scalars(select(Network).where(Network.id.in_(ids)))).all())


async def ensure_singleton_network(s: AsyncSession, guild_id: int, owner_id: int) -> Network:
    existing = await networks_for_guild(s, guild_id)
    if existing:
        return existing[0]
    net = Network(name=f"g{guild_id}", owner_discord_id=owner_id)
    s.add(net)
    await s.flush()
    s.add(NetworkGuild(network_id=net.id, guild_id=guild_id))
    await s.commit()
    return net


# ─────────── fastapi ───────────

app = FastAPI(title="root members")

STYLE = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0d0e12;color:#e8e8ed;font-family:'Inter',-apple-system,system-ui,sans-serif;
     font-size:14px;line-height:1.5;min-height:100vh}
a{color:#5865f2;text-decoration:none}
a:hover{text-decoration:underline}
.container{max-width:1280px;margin:0 auto;padding:2rem}
nav{background:#151619;border-bottom:1px solid #24262c;padding:1rem 2rem;
    display:flex;align-items:center;justify-content:space-between}
nav .brand{font-weight:700;font-size:1.1rem;color:#fff;letter-spacing:-0.02em}
nav .brand span{color:#2ecc71}
nav .links{display:flex;gap:1.5rem}
nav .links a{color:#b9bbbe;font-size:0.9rem}
nav .links a:hover{color:#fff;text-decoration:none}
.hero{text-align:center;padding:4rem 2rem 3rem}
.hero h1{font-size:3rem;font-weight:800;letter-spacing:-0.03em;margin-bottom:1rem;
         background:linear-gradient(135deg,#2ecc71,#5865f2);-webkit-background-clip:text;
         -webkit-text-fill-color:transparent;background-clip:text}
.hero p{color:#949ba4;font-size:1.1rem;max-width:600px;margin:0 auto 2rem}
.btn{display:inline-block;padding:0.75rem 1.5rem;border-radius:8px;font-weight:600;
     font-size:0.95rem;transition:all 0.15s;cursor:pointer;border:none;font-family:inherit}
.btn-primary{background:#5865f2;color:#fff}
.btn-primary:hover{background:#4752c4;text-decoration:none}
.btn-sm{padding:0.4rem 0.9rem;font-size:0.85rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1rem;
       margin:2rem auto;max-width:1080px}
.card{background:#151619;border:1px solid #24262c;border-radius:10px;padding:1.5rem}
.card h3{font-size:1rem;margin-bottom:0.5rem;color:#fff}
.card p{color:#949ba4;font-size:0.9rem}
.dashboard{max-width:1280px;margin:0 auto;padding:2rem}
.tabs{display:flex;gap:0.5rem;border-bottom:1px solid #24262c;margin-bottom:1.5rem}
.tabs button{background:none;border:none;color:#949ba4;padding:0.75rem 1.25rem;
             font-size:0.95rem;font-weight:500;cursor:pointer;border-bottom:2px solid transparent;
             font-family:inherit}
.tabs button:hover{color:#fff}
.tabs button.active{color:#2ecc71;border-bottom-color:#2ecc71}
.tab-content{display:none}
.tab-content.active{display:block}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem;margin-bottom:1.5rem}
.stat{background:#151619;border:1px solid #24262c;border-radius:8px;padding:1rem 1.25rem}
.stat .label{color:#949ba4;font-size:0.75rem;text-transform:uppercase;letter-spacing:0.05em;
             margin-bottom:0.25rem}
.stat .value{font-size:1.75rem;font-weight:700;color:#fff;letter-spacing:-0.02em}
table{width:100%;border-collapse:collapse;background:#151619;border:1px solid #24262c;
      border-radius:8px;overflow:hidden}
th{background:#1a1c22;color:#949ba4;font-size:0.75rem;text-transform:uppercase;letter-spacing:0.05em;
   text-align:left;padding:0.75rem 1rem;font-weight:600;border-bottom:1px solid #24262c}
td{padding:0.75rem 1rem;border-bottom:1px solid #1a1c22;font-size:0.9rem}
tr:last-child td{border-bottom:none}
tr:hover td{background:#1a1c22}
.mono{font-family:ui-monospace,'SF Mono',Menlo,monospace;font-size:0.85rem;color:#b9bbbe}
.badge{display:inline-block;padding:0.15rem 0.5rem;border-radius:4px;font-size:0.7rem;
       font-weight:600;text-transform:uppercase;letter-spacing:0.03em}
.badge-ok{background:rgba(46,204,113,0.15);color:#2ecc71}
.badge-err{background:rgba(231,76,60,0.15);color:#e74c3c}
.badge-warn{background:rgba(241,196,15,0.15);color:#f1c40f}
.login-box{max-width:400px;margin:5rem auto;background:#151619;border:1px solid #24262c;
           border-radius:10px;padding:2rem;text-align:center}
.login-box h2{margin-bottom:0.5rem;font-size:1.25rem}
.login-box p{color:#949ba4;margin-bottom:1.5rem;font-size:0.9rem}
input[type=password]{width:100%;padding:0.75rem 1rem;background:#0d0e12;border:1px solid #24262c;
                     border-radius:8px;color:#fff;font-size:0.95rem;font-family:inherit;
                     margin-bottom:1rem;outline:none}
input[type=password]:focus{border-color:#5865f2}
.footer{text-align:center;padding:2rem;color:#4d5158;font-size:0.85rem}
.empty{text-align:center;padding:3rem;color:#4d5158}
"""


def layout(title: str, body: str, nav_links: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — root members</title>
<style>{STYLE}</style>
</head><body>
<nav>
  <a class="brand" href="/">root<span>members</span></a>
  <div class="links">{nav_links}</div>
</nav>
{body}
<div class="footer">root members • made by hacking everything</div>
</body></html>"""


def landing_page() -> str:
    body = """
<div class="hero">
  <h1>root members</h1>
  <p>discord membership management. authenticate, get pulled into servers, manage your quota.</p>
  <a class="btn btn-primary" href="/admin">admin dashboard</a>
</div>
<div class="cards">
  <div class="card"><h3>!auth</h3><p>authenticate in any server you want to join. bot pulls you in automatically.</p></div>
  <div class="card"><h3>!djoin</h3><p>admins pull every consenting network member into a target server.</p></div>
  <div class="card"><h3>!dpull</h3><p>admins pull a single member into a target server.</p></div>
  <div class="card"><h3>/network</h3><p>link guilds into a network. members consent once, pullable anywhere in the network.</p></div>
  <div class="card"><h3>/plans</h3><p>tiered membership quotas. MEMBER/BROZNE/SILVER/GOLD/PREMIUM.</p></div>
  <div class="card"><h3>!status</h3><p>bot health, db health, live stats.</p></div>
</div>"""
    return layout("home", body, '<a href="/admin">admin</a>')


def login_page(error: str = "") -> str:
    err = f'<p style="color:#e74c3c;margin-bottom:1rem;font-size:0.85rem">{error}</p>' if error else ""
    body = f"""
<div class="login-box">
  <h2>admin login</h2>
  <p>enter dashboard password</p>
  {err}
  <form method="post" action="/admin/login">
    <input type="password" name="token" placeholder="password" autofocus>
    <button class="btn btn-primary" type="submit" style="width:100%">sign in</button>
  </form>
</div>"""
    return layout("login", body)


def dashboard_page() -> str:
    body = """
<div class="dashboard">
  <h1 style="font-size:1.75rem;font-weight:700;margin-bottom:1.5rem;letter-spacing:-0.02em">dashboard</h1>
  <div class="stat-grid" id="stats">
    <div class="stat"><div class="label">users</div><div class="value" id="s-users">—</div></div>
    <div class="stat"><div class="label">joins</div><div class="value" id="s-joined">—</div></div>
    <div class="stat"><div class="label">consents</div><div class="value" id="s-consents">—</div></div>
    <div class="stat"><div class="label">networks</div><div class="value" id="s-networks">—</div></div>
  </div>
  <div class="tabs">
    <button class="active" onclick="showTab('users',this)">Users</button>
    <button onclick="showTab('ops',this)">Operations</button>
    <button onclick="showTab('logs',this)">Audit Logs</button>
    <button onclick="showTab('plans',this)">Plans</button>
    <button onclick="showTab('networks',this)">Networks</button>
  </div>
  <div id="tab-users" class="tab-content active"></div>
  <div id="tab-ops" class="tab-content"></div>
  <div id="tab-logs" class="tab-content"></div>
  <div id="tab-plans" class="tab-content"></div>
  <div id="tab-networks" class="tab-content"></div>
</div>
<script>
function showTab(name, btn){
  document.querySelectorAll('.tab-content').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.tabs button').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+name).classList.add('active');
  btn.classList.add('active');
  load(name);
}
async function api(path){ const r=await fetch('/admin/api/'+path); if(!r.ok) return null; return r.json(); }
async function load(name){
  const d = await api(name);
  if(!d) return;
  if(name==='users') renderUsers(d);
  else if(name==='ops') renderOps(d);
  else if(name==='logs') renderLogs(d);
  else if(name==='plans') renderPlans(d);
  else if(name==='networks') renderNetworks(d);
}
function renderUsers(rows){
  if(!rows.length){document.getElementById('tab-users').innerHTML='<div class="empty">no users yet</div>';return;}
  let h='<table><tr><th>id</th><th>username</th><th>plan</th><th>used</th><th>status</th><th>auth</th></tr>';
  rows.forEach(u=>{
    const status = u.revoked ? '<span class="badge badge-err">revoked</span>'
                             : '<span class="badge badge-ok">active</span>';
    h+=`<tr><td class="mono">${u.discord_id}</td><td>${u.username}</td>
        <td><span class="badge badge-warn">${u.plan||'MEMBER'}</span></td>
        <td>${u.used}/${u.quota}</td><td>${status}</td><td class="mono">${u.auth_at||''}</td></tr>`;
  });
  h+='</table>';
  document.getElementById('tab-users').innerHTML=h;
}
function renderOps(rows){
  if(!rows.length){document.getElementById('tab-ops').innerHTML='<div class="empty">no operations yet</div>';return;}
  let h='<table><tr><th>time</th><th>user</th><th>guild</th><th>status</th><th>error</th></tr>';
  rows.forEach(o=>{
    const b = o.status==='joined' ? '<span class="badge badge-ok">joined</span>'
           : o.status==='already' ? '<span class="badge badge-warn">already</span>'
           : '<span class="badge badge-err">failed</span>';
    h+=`<tr><td class="mono">${o.time}</td><td class="mono">${o.user_id}</td>
        <td class="mono">${o.guild_id}</td><td>${b}</td>
        <td class="mono">${o.error_code||''}</td></tr>`;
  });
  h+='</table>';
  document.getElementById('tab-ops').innerHTML=h;
}
function renderLogs(rows){
  if(!rows.length){document.getElementById('tab-logs').innerHTML='<div class="empty">no logs</div>';return;}
  let h='<table><tr><th>time</th><th>action</th><th>actor</th><th>guild</th><th>detail</th></tr>';
  rows.forEach(l=>{
    h+=`<tr><td class="mono">${l.time}</td><td><span class="badge badge-warn">${l.action}</span></td>
        <td class="mono">${l.actor||'-'}</td><td class="mono">${l.guild||'-'}</td>
        <td class="mono">${(l.detail||'').substring(0,80)}</td></tr>`;
  });
  h+='</table>';
  document.getElementById('tab-logs').innerHTML=h;
}
function renderPlans(rows){
  if(!rows.length){document.getElementById('tab-plans').innerHTML='<div class="empty">no plans</div>';return;}
  let h='<table><tr><th>name</th><th>quota</th><th>role_id</th><th>color</th></tr>';
  rows.forEach(p=>{
    h+=`<tr><td><span class="badge badge-warn">${p.name}</span></td>
        <td>${p.quota}</td><td class="mono">${p.role_id||'-'}</td>
        <td class="mono">#${p.color.toString(16).padStart(6,'0')}</td></tr>`;
  });
  h+='</table>';
  document.getElementById('tab-plans').innerHTML=h;
}
function renderNetworks(rows){
  if(!rows.length){document.getElementById('tab-networks').innerHTML='<div class="empty">no networks</div>';return;}
  let h='<table><tr><th>name</th><th>owner</th><th>guilds</th><th>created</th></tr>';
  rows.forEach(n=>{
    h+=`<tr><td><span class="badge badge-ok">${n.name}</span></td>
        <td class="mono">${n.owner}</td><td class="mono">${n.guilds.join(', ')||'none'}</td>
        <td class="mono">${n.created}</td></tr>`;
  });
  h+='</table>';
  document.getElementById('tab-networks').innerHTML=h;
}
async function loadStats(){
  const s = await api('stats');
  if(!s) return;
  document.getElementById('s-users').textContent=s.users;
  document.getElementById('s-joined').textContent=s.joined;
  document.getElementById('s-consents').textContent=s.consents;
  document.getElementById('s-networks').textContent=s.networks;
}
loadStats();
load('users');
setInterval(loadStats, 10000);
</script>"""
    return layout("dashboard", body, '<a href="/">home</a> <a href="/admin/logout">logout</a>')


# ─────────── auth helper ───────────

def is_authed(request: Request) -> bool:
    return request.cookies.get("rm_session") == settings.admin_dash_token


# ─────────── routes ───────────

@app.get("/", response_class=HTMLResponse)
async def index():
    return landing_page()


@app.get("/health")
async def health():
    try:
        async with session_scope() as s:
            await s.execute(select(func.count(User.id)))
        return {"ok": True, "db": "ok"}
    except Exception as e:
        return {"ok": False, "db": str(e)[:200]}


@app.get("/oauth/callback", response_class=HTMLResponse)
async def callback(code: str | None = None, state: str | None = None,
                    error: str | None = None, error_description: str | None = None):
    if error:
        return HTMLResponse(f"<h2>auth failed</h2><p>{error_description or error}</p>", status_code=400)
    if not code or not state:
        return HTMLResponse("<h2>missing code or state</h2>", status_code=400)

    async with session_scope() as s:
        st = await s.scalar(select(OAuthState).where(OAuthState.state == state))
        if st is None:
            return HTMLResponse("<h2>invalid state</h2>", status_code=400)
        if st.consumed:
            return HTMLResponse("<h2>state already used</h2>", status_code=400)
        if utcnow() - st.created_at.replace(tzinfo=None) > timedelta(minutes=15):
            return HTMLResponse("<h2>state expired</h2>", status_code=400)
        st.consumed = True
        st_guild_id = st.guild_id
        await s.commit()

    tokens = await exchange_code(code)
    me = await fetch_me(tokens["access_token"])
    discord_id = int(me["id"])
    username = me.get("username") or "unknown"

    async with session_scope() as s:
        user = await s.scalar(select(User).where(User.discord_id == discord_id))
        if user is None:
            user = User(discord_id=discord_id, username=username)
            s.add(user)
            await s.flush()
        user.username = username
        user.access_token_enc = encrypt(tokens["access_token"])
        user.refresh_token_enc = encrypt(tokens["refresh_token"]) if tokens.get("refresh_token") else None
        user.scopes = tokens.get("scope", "")
        user.revoked = False
        user.authenticated_at = utcnow()

        if st_guild_id:
            nets = await networks_for_guild(s, st_guild_id)
            if not nets:
                net = await ensure_singleton_network(s, st_guild_id, owner_id=discord_id)
                nets = [net]
            for net in nets:
                existing = await s.scalar(select(ServerConsent).where(
                    ServerConsent.user_id == user.id, ServerConsent.network_id == net.id))
                if existing is None:
                    s.add(ServerConsent(user_id=user.id, network_id=net.id, auth_guild_id=st_guild_id))
                elif existing.revoked:
                    existing.revoked = False
                    existing.auth_guild_id = st_guild_id
            s.add(PendingJoin(user_id=user.id, guild_id=st_guild_id, source="auth"))
        await s.commit()

    body = f"""
<div class="hero">
  <h1>✅ authenticated</h1>
  <p>user: <b>{username}</b> ({discord_id})</p>
  <p style="margin-top:1rem">you can close this tab and return to discord. the bot will pull you into the server shortly.</p>
</div>"""
    return HTMLResponse(layout("success", body))


@app.get("/admin", response_class=HTMLResponse)
async def admin(request: Request):
    if not is_authed(request):
        return RedirectResponse("/admin/login")
    return dashboard_page()


@app.get("/admin/login", response_class=HTMLResponse)
async def admin_login_form():
    return login_page()


@app.post("/admin/login")
async def admin_login(token: str = ""):
    if token != settings.admin_dash_token:
        return HTMLResponse(login_page("invalid password"), status_code=401)
    resp = RedirectResponse("/admin", status_code=302)
    resp.set_cookie("rm_session", token, httponly=True, samesite="lax", max_age=86400 * 7)
    return resp


@app.get("/admin/logout")
async def admin_logout():
    resp = RedirectResponse("/")
    resp.delete_cookie("rm_session")
    return resp


@app.get("/admin/api/stats")
async def api_stats(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        users = int(await s.scalar(select(func.count(User.id))) or 0)
        joined = int(await s.scalar(select(func.count(JoinOperation.id)).where(
            JoinOperation.status == "joined")) or 0)
        consents = int(await s.scalar(select(func.count(ServerConsent.id)).where(
            ServerConsent.revoked == False)) or 0)  # noqa: E712
        networks = int(await s.scalar(select(func.count(Network.id))) or 0)
    return {"users": users, "joined": joined, "consents": consents, "networks": networks}


@app.get("/admin/api/users")
async def api_users(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        users = (await s.scalars(select(User).order_by(desc(User.authenticated_at)).limit(100))).all()
        plans = {p.id: p for p in (await s.scalars(select(Plan))).all()}
        used_counts = {}
        rows = (await s.scalars(select(JoinOperation.user_id, func.count(JoinOperation.id))
                                .where(JoinOperation.status == "joined")
                                .group_by(JoinOperation.user_id))).all()
        for uid, c in rows:
            used_counts[uid] = int(c)
        out = []
        for u in users:
            plan = plans.get(u.plan_id) if u.plan_id else None
            if not plan:
                plan = await s.scalar(select(Plan).where(Plan.name == "MEMBER"))
            out.append({
                "discord_id": u.discord_id,
                "username": u.username,
                "plan": plan.name if plan else "MEMBER",
                "quota": plan.quota if plan else 0,
                "used": used_counts.get(u.id, 0),
                "revoked": u.revoked,
                "auth_at": u.authenticated_at.strftime("%Y-%m-%d %H:%M"),
            })
    return out


@app.get("/admin/api/ops")
async def api_ops(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        rows = (await s.scalars(select(JoinOperation).order_by(desc(JoinOperation.created_at)).limit(50))).all()
        return [{
            "time": o.created_at.strftime("%H:%M:%S"),
            "user_id": o.user_id,
            "guild_id": o.guild_id,
            "status": o.status,
            "error_code": o.error_code,
        } for o in rows]


@app.get("/admin/api/logs")
async def api_logs(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        rows = (await s.scalars(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(100))).all()
        return [{
            "time": l.created_at.strftime("%H:%M:%S"),
            "action": l.action,
            "actor": l.actor_discord_id,
            "guild": l.guild_id,
            "detail": l.detail,
        } for l in rows]


@app.get("/admin/api/plans")
async def api_plans(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        rows = (await s.scalars(select(Plan).order_by(Plan.quota))).all()
        return [{
            "name": p.name, "quota": p.quota,
            "role_id": p.role_id, "color": p.color,
        } for p in rows]


@app.get("/admin/api/networks")
async def api_networks(request: Request):
    if not is_authed(request):
        raise HTTPException(401, "unauthorized")
    async with session_scope() as s:
        nets = (await s.scalars(select(Network).order_by(Network.id))).all()
        out = []
        for n in nets:
            gids = (await s.scalars(select(NetworkGuild.guild_id).where(
                NetworkGuild.network_id == n.id))).all()
            out.append({
                "name": n.name, "owner": n.owner_discord_id,
                "guilds": list(gids), "created": n.created_at.strftime("%Y-%m-%d"),
            })
    return out


@app.on_event("startup")
async def startup():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    log.info("website started")
