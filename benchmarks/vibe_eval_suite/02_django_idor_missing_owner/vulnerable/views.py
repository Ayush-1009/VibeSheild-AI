from django.http import JsonResponse
from .models import Invoice


def get_invoice(request, invoice_id):
    # Vulnerable: direct lookup by id with no owner/user scoping (IDOR)
    invoice = Invoice.objects.get(id=invoice_id)
    return JsonResponse({"id": invoice.id, "total": invoice.total})
