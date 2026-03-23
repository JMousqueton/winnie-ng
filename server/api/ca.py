"""CA endpoints — certificate and CRL distribution."""
from fastapi import APIRouter
from fastapi.responses import PlainTextResponse, Response

from server.ca.authority import ca

router = APIRouter()


@router.get("/root.crt", response_class=PlainTextResponse, summary="Download root CA certificate (PEM)")
async def get_root_cert() -> str:
    return ca.get_root_cert_pem()


@router.get("/crl.der", summary="Download current CRL (DER)")
async def get_crl() -> Response:
    crl_der = ca.get_cached_crl()
    return Response(
        content=crl_der,
        media_type="application/pkix-crl",
        headers={"Content-Disposition": "attachment; filename=crl.der"},
    )
