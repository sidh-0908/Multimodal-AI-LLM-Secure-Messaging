
import os
import time
import warnings

try:
    import pytesseract
except ImportError:
    pytesseract = None

from PIL import Image

from ai_engine.analysis_policy import (
    AnalysisBudgetExceeded,
    check_analysis_budget,
    remaining_analysis_seconds,
)

try:
    MAX_OCR_PIXELS = max(1, min(int(os.getenv("SECURECHAT_MAX_OCR_PIXELS", "16000000")), 1_000_000_000))
except (TypeError, ValueError):
    MAX_OCR_PIXELS = 16_000_000
MAX_IMAGE_FRAMES = 5
try:
    MAX_OCR_SECONDS = max(1, min(int(os.getenv("SECURECHAT_OCR_TIMEOUT_SECONDS", "15")), 600))
    MAX_IMAGE_PROCESSING_SECONDS = max(
        1, min(int(os.getenv("SECURECHAT_MAX_FILE_PROCESSING_SECONDS", "60")), 3600)
    )
except (TypeError, ValueError):
    MAX_OCR_SECONDS = 15
    MAX_IMAGE_PROCESSING_SECONDS = 60


def extract_image_text_from_image(image: Image.Image) -> str:
    """
    Extract text from an in-memory PIL image using Tesseract OCR.
    """
    check_analysis_budget()
    if image.width * image.height > MAX_OCR_PIXELS:
        return "[OCR skipped: image exceeds the safe pixel limit.]"

    if pytesseract is None:
        return "[OCR unavailable: the pytesseract package is not installed.]"

    if image.mode not in ("RGB", "L"):
        image = image.convert("RGB")

    check_analysis_budget()
    remaining_seconds = remaining_analysis_seconds()
    timeout = (
        min(MAX_OCR_SECONDS, remaining_seconds)
        if remaining_seconds is not None else MAX_OCR_SECONDS
    )
    if timeout <= 0:
        check_analysis_budget()
    try:
        extracted_text = pytesseract.image_to_string(
            image,
            timeout=timeout,
        )
        check_analysis_budget()
    except AnalysisBudgetExceeded:
        raise
    except Exception as error:
        check_analysis_budget()
        error_name = type(error).__name__.lower()
        if "timeout" in error_name or any(
            phrase in str(error).lower() for phrase in ("timeout", "timed out")
        ):
            return "[OCR incomplete: OCR exceeded its configured time limit.]"
        if "notfound" in error_name or "not found" in str(error).lower():
            return "[OCR unavailable: the Tesseract executable is not installed.]"
        return "[OCR incomplete: the image text could not be extracted.]"

    return extracted_text.strip()


def extract_image_text(file_path: str) -> str:
    """
    Extract text from an image file using Tesseract OCR.
    """
    sections = []
    deadline = time.monotonic() + MAX_IMAGE_PROCESSING_SECONDS
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(file_path) as image:
            frame_count = getattr(image, "n_frames", 1)
            inspected_frames = min(frame_count, MAX_IMAGE_FRAMES)
            for frame_index in range(inspected_frames):
                if time.monotonic() >= deadline:
                    sections.append(
                        "[OCR incomplete: image processing exceeded its configured time limit.]"
                    )
                    break
                image.seek(frame_index)
                # Check dimensions before copy(), which forces Pillow to decode
                # the frame and could otherwise allocate an oversized bitmap.
                if image.width * image.height > MAX_OCR_PIXELS:
                    sections.append(
                        f"[OCR skipped: image frame {frame_index + 1} exceeds the safe pixel limit.]"
                    )
                    continue
                text = extract_image_text_from_image(image.copy())
                if text:
                    prefix = f"[IMAGE FRAME {frame_index + 1}]\n" if frame_count > 1 else ""
                    sections.append(prefix + text)
            if frame_count > inspected_frames:
                sections.append(
                    f"[OCR truncated: only the first {MAX_IMAGE_FRAMES} image frames were inspected.]"
                )
    return "\n\n".join(sections)
