"""Synthetic multi-hub Next.js + FastAPI repository for `wythe-plugin-hub-topology` (#146).

Every name is invented. The fixture is static scan input only: it is parsed, never run.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

_BACKEND_MODELS = """from sqlalchemy import Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class ParcelClaim(Base):
    __tablename__ = "parcel_claims"
    id = Column(Integer, primary_key=True)
    status = Column(String, nullable=False)


class CourierShift(Base):
    __tablename__ = "courier_shifts"
    id = Column(Integer, primary_key=True)
    courier_name = Column(String, nullable=False)
"""

_BACKEND_CLAIMS = """from fastapi import APIRouter

from app.models import ParcelClaim

router = APIRouter()


@router.get("/api/v1/claims")
def list_claims(db):
    return db.query(ParcelClaim).all()


@router.post("/api/v1/claims/{claim_id}/approve")
def approve_claim(claim_id: int, db):
    row = db.get(ParcelClaim, claim_id)
    row.status = "approved"
    db.add(row)
    db.commit()
    return row
"""

_BACKEND_SHIFTS = """from fastapi import APIRouter

from app.models import CourierShift

router = APIRouter()


@router.get("/api/v1/shifts")
def list_shifts(db):
    return db.query(CourierShift).all()
"""

_FRONTEND: dict[str, str] = {
    "src/features/claims/api.ts": """export async function fetchClaims() {
  const res = await fetch('/api/v1/claims');
  return res.json();
}

export async function approveClaim(id: number) {
  return fetch(`/api/v1/claims/${id}/approve`, { method: 'POST' });
}

export function claimsHref(id?: number): string {
  return id ? `/claims?focus=${id}` : '/claims';
}
""",
    "src/features/claims/ClaimReviewQueue.tsx": """import { approveClaim, fetchClaims } from './api';

export function ClaimReviewQueue() {
  void fetchClaims();
  return <button type="button" onClick={() => approveClaim(1)}>Approve</button>;
}
""",
    "src/features/claims/ClaimDetailCard.tsx": """import { fetchClaims } from './api';

export function ClaimDetailCard({ id }: { id: number }) {
  void fetchClaims();
  return <article>Claim {id}</article>;
}
""",
    "src/features/claims/ClaimHistoryDrawer.tsx": """export function ClaimHistoryDrawer() {
  return <aside>History</aside>;
}
""",
    "src/features/claims/index.ts": """export { ClaimDetailCard } from './ClaimDetailCard';
""",
    "src/features/shift/api.ts": """export async function fetchShifts() {
  const res = await fetch('/api/v1/shifts');
  return res.json();
}
""",
    "src/features/shift/CourierPanel.tsx": """import { fetchShifts } from './api';

export function CourierPanel() {
  void fetchShifts();
  return <section>Courier</section>;
}
""",
    "src/components/ui/Dialog.tsx": """export function Dialog({ children }: { children: React.ReactNode }) {
  return <div role="dialog">{children}</div>;
}
export function Drawer({ children }: { children: React.ReactNode }) {
  return <div>{children}</div>;
}
export function openDialog(component: unknown) {
  return component;
}
""",
    "src/components/nav.ts": """export const NAV_ITEMS = [
  { href: '/inbox', label: 'Inbox', group: 'Dispatch' },
  { href: '/claims', label: 'Parcel Claims', group: 'Dispatch' },
];
""",
    "src/app/layout.tsx": """export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="en"><body>{children}</body></html>;
}
""",
    "src/app/inbox/page.tsx": """import Link from 'next/link';
import { ClaimReviewQueue } from '@/features/claims/ClaimReviewQueue';
import { ClaimHistoryDrawer } from '@/features/claims/ClaimHistoryDrawer';

// <ClaimReviewQueue /> in a comment is not a surface.
const sample = '<ClaimDetailCard />';

export default function InboxPage() {
  const recent: string[] = [];
  recent.push('/claims');
  return (
    <main>
      <h1>Don't miss today's inbox</h1>
      <ClaimReviewQueue />
      <ClaimHistoryDrawer />
      <Link href="/shifts?courier=1">Open shifts</Link>
      <p>{sample}{recent.length}</p>
    </main>
  );
}
""",
    "src/app/shifts/page.tsx": """'use client';
import { useRouter } from 'next/navigation';
import { Dialog, Drawer } from '@/components/ui/Dialog';
import { ClaimDetailCard } from '@/features/claims';
import { claimsHref } from '@/features/claims/api';
import { CourierPanel } from '@/features/shift/CourierPanel';

export default function ShiftsPage() {
  const router = useRouter();
  return (
    <main>
      <CourierPanel />
      <Dialog>
        <ClaimDetailCard id={1} />
      </Dialog>
      <Drawer side="right">
        <ClaimDetailCard id={2} />
      </Drawer>
      <button type="button" onClick={() => router.push(claimsHref(3))}>Open claim</button>
    </main>
  );
}
""",
    "src/app/claims/page.tsx": """import { openDialog } from '@/components/ui/Dialog';
import { ClaimReviewQueue } from '@/features/claims/ClaimReviewQueue';
import { CourierPanel } from '@/features/shift/CourierPanel';

export default function ClaimsPage() {
  return (
    <main>
      <ClaimReviewQueue />
      <div role="dialog" aria-modal="true">
        <CourierPanel />
      </div>
      <button type="button" onClick={() => openDialog(CourierPanel)}>Courier</button>
    </main>
  );
}
""",
}


_BACKEND: dict[str, str] = {
    "models.py": _BACKEND_MODELS,
    "claims_routes.py": _BACKEND_CLAIMS,
    "shift_routes.py": _BACKEND_SHIFTS,
}


def write_hub_fixture(
    repo_dir: Path, *, manifest: str | None = None, backend: dict[str, str] | None = None
) -> Path:
    """Write the fixture repository (optionally with `.wythe/hubs.yaml`) and commit it.

    `backend` replaces the modules under `backend/app/`; the frontend stays the same.
    """
    (repo_dir / "backend" / "app").mkdir(parents=True, exist_ok=True)
    for name, text in (backend or _BACKEND).items():
        module = repo_dir / "backend" / "app" / name
        module.parent.mkdir(parents=True, exist_ok=True)
        module.write_text(text, encoding="utf-8")
    for rel, text in _FRONTEND.items():
        path = repo_dir / "frontend" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if manifest is not None:
        (repo_dir / ".wythe").mkdir(exist_ok=True)
        (repo_dir / ".wythe" / "hubs.yaml").write_text(manifest, encoding="utf-8")
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=fixture",
           "-c", "user.email=fixture@example.invalid"]
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run([*git, "commit", "-qm", "fixture"], cwd=repo_dir, check=True, capture_output=True)
    return repo_dir
