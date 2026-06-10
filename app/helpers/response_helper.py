# helpers/response_helper.py

from fastapi.responses import JSONResponse


class ResponseHelper:

    @staticmethod
    def success(data, message="Success"):
        return JSONResponse(
            status_code=200,
            content={
                "success": True,
                "message": message,
                "data": data
            }
        )

    @staticmethod
    def error(message, status_code=400):
        return JSONResponse(
            status_code=status_code,
            content={
                "success": False,
                "message": message,
                "data": None
            }
        )