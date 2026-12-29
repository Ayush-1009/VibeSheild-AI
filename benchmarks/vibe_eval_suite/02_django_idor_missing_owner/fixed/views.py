from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from .models import Invoice


@login_required
def get_invoice(request, invoice_id):
    # Fixed: scoped strictly to the authenticated user
    invoice = Invoice.objects.get(id=invoice_id, user=request.user)
    return JsonResponse({"id": invoice.id, "total": invoice.total})
