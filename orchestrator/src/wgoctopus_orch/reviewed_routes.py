"""Default-off administrator endpoints for reviewed execution."""
import os

import httpx
from fastapi import Depends, HTTPException, Response
from sqlalchemy.orm import Session

from .models import Event, Node
from .reviewed_apply import ReviewRefused, ReviewStore, execute, preview


def register_reviewed_routes(app, admin, db, crypto):
    app.state.reviewed_plans = ReviewStore()

    def refused(session, node_id, actor, code):
        session.add(Event(kind='reconcile.review_refused', subject=str(node_id),
                          data={'actor': str(actor), 'code': code}))
        session.commit()

    def gate(session, node_id, actor):
        if getattr(app.state, 'observation_only', False):
            refused(session, node_id, actor, 'observation_only')
            raise HTTPException(409, detail={'code': 'observation_only'})
        if os.getenv('WGOCTOPUS_REVIEWED_EXECUTION', '').lower() != 'true':
            refused(session, node_id, actor, 'reviewed_execution_disabled')
            raise HTTPException(409, detail={'code': 'reviewed_execution_disabled'})
        if not app.state.reconciler:
            refused(session, node_id, actor, 'reconciler_disabled')
            raise HTTPException(503, 'reconciler disabled')

    @app.post('/v1/nodes/{ident}/dangerous-preview')
    async def create_review(ident: int, response: Response, actor=Depends(admin), s: Session = Depends(db)):  # noqa: B008
        gate(s, ident, actor)
        response.headers['Cache-Control'] = 'no-store'
        node = s.get(Node, ident)
        if not node:
            refused(s, ident, actor, 'unknown_node')
            raise HTTPException(404, 'unknown node')
        try:
            return await preview(s, ident, actor, app.state.reconciler.transport_factory(node), crypto, app.state.reviewed_plans)
        except (ReviewRefused, httpx.HTTPStatusError):
            refused(s, ident, actor, 'preview_unsupported_or_stale')
            raise HTTPException(409, detail={'code': 'preview_unsupported_or_stale'}) from None
        except Exception:  # noqa: BLE001 - fail closed on unexpected failures
            refused(s, ident, actor, 'preview_unavailable')
            raise HTTPException(503, detail={'code': 'preview_unavailable'}) from None

    @app.post('/v1/nodes/{ident}/dangerous-approval')
    async def confirm_review(ident: int, body: dict, response: Response, actor=Depends(admin), s: Session = Depends(db)):  # noqa: B008
        gate(s, ident, actor)
        response.headers['Cache-Control'] = 'no-store'
        if (set(body) != {'review_token', 'plan_digest', 'confirm'} or body['confirm'] is not True or
                not isinstance(body['review_token'], str) or not 1 <= len(body['review_token']) <= 128 or
                not isinstance(body['plan_digest'], str) or len(body['plan_digest']) != 64):
            refused(s, ident, actor, 'invalid_confirmation')
            raise HTTPException(422, 'explicit confirmation and review token required')
        try:
            return await execute(s, ident, actor, body['review_token'], body['plan_digest'], app.state.reconciler.transport_factory, crypto, app.state.reviewed_plans)
        except ReviewRefused:
            refused(s, ident, actor, 'review_stale')
            raise HTTPException(409, detail={'code': 'review_stale', 'retry': False}) from None
        except Exception:  # noqa: BLE001 - fail closed on unexpected failures
            raise HTTPException(503, detail={'code': 'execution_uncertain', 'retry': False}) from None
