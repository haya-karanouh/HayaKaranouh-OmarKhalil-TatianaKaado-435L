"""HTTP routes for the assets service."""

from flask import Blueprint, g, request
from common.auth import require_roles
from common.constants import ADMIN, ANALYST, AUDITOR
from common.validators import require_json_body

from common.errors import success_response
from services.assets.service import AssetsService

blueprint = Blueprint("assets", __name__)
service = AssetsService()


@blueprint.get("/health")
def health():
    """Author: Omar Khalil. Return assets service health."""
    return success_response("assets service is healthy", service.health())


@blueprint.post('/assets')
@require_roles(ADMIN)
def create():
    """Author: Omar Khalil. Asset created."""
    return success_response('Asset created', service.create(require_json_body(), g.user), 201)


@blueprint.put('/assets/<int:asset_id>')
@require_roles(ADMIN)
def update(asset_id):
    """Author: Omar Khalil. Asset updated."""
    return success_response('Asset updated', service.update(asset_id, require_json_body(), g.user))


@blueprint.delete('/assets/<int:asset_id>')
@require_roles(ADMIN)
def delete(asset_id):
    """Author: Omar Khalil. Asset deleted."""
    return success_response('Asset deleted', service.delete(asset_id, g.user))


@blueprint.get('/assets')
@require_roles(ADMIN, AUDITOR)
def list_assets():
    """Author: Omar Khalil. Assets retrieved."""
    return success_response('Assets retrieved', {'assets': service.list()})


@blueprint.get('/assets/<int:asset_id>')
@require_roles(ADMIN, ANALYST, AUDITOR)
def get(asset_id):
    """Author: Omar Khalil. Asset retrieved."""
    return success_response('Asset retrieved', service.get(asset_id))


@blueprint.get('/assets/search')
@require_roles(ADMIN, ANALYST, AUDITOR)
def search():
    """Author: Omar Khalil. Assets retrieved."""
    return success_response('Assets retrieved', {'assets': service.list(request.args)})

@blueprint.get("/ready")
def ready():
    """Omar Khalil: verify the asset table and the required Users service."""
    import requests
    from sqlalchemy import select
    from sqlalchemy.exc import SQLAlchemyError
    from werkzeug.exceptions import ServiceUnavailable

    from common.db import db
    from common.models import Asset
    from common.service_client import call_service

    try:
        db.session.execute(select(Asset.id).limit(1))
    except SQLAlchemyError as error:
        raise ServiceUnavailable("Assets database is unavailable") from error

    try:
        response = call_service("GET", "users", "/health")
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise ValueError("Invalid Users health response")
    except (requests.RequestException, ValueError) as error:
        raise ServiceUnavailable("Users service is unavailable") from error

    return success_response("Assets service is ready", {"database": "up", "users": "up"})
