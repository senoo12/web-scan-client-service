# routers/scanner.py

from fastapi import APIRouter, Depends

from app.schemas.request import ScanRequest
from app.services.client_security_service import (
    ClientSecurityService
)
from app.services.vulnerability_service import (
    VulnerabilityService
)
from app.helpers.response_helper import (
    ResponseHelper
)
from app.core.api_key import validate_api_key

router = APIRouter(
    prefix="/scanner",
    tags=["Scanner"]
)


@router.post("/website")
async def scan_website(
    payload: ScanRequest,
    _=Depends(validate_api_key)
):

    client_side = (
        ClientSecurityService.analyze(
            payload.url
        )
    )

    vulnerability = (
        VulnerabilityService.analyze(
            payload.url
        )
    )

    return ResponseHelper.success({
        "client_side_security": client_side,
        "vulnerability_assessment": vulnerability
    })