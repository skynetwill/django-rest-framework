from django.contrib import admin
from django.contrib.admin.utils import quote
from django.contrib.admin.views.main import ChangeList
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from rest_framework.authtoken.models import Token, TokenProxy

User = get_user_model()


class TokenChangeList(ChangeList):
    """Map to matching User id"""
    def url_for_result(self, result):
        pk = result.user.pk
        return reverse('admin:%s_%s_change' % (self.opts.app_label,
                                               self.opts.model_name),
                       args=(quote(pk),),
                       current_app=self.model_admin.admin_site.name)


@admin.register(TokenProxy)
class TokenAdmin(admin.ModelAdmin):
    list_display = ('key', 'user', 'created')
    list_filter = ('created',)
    fields = ('user',)
    search_fields = ('user__%s' % User.USERNAME_FIELD,)
    search_help_text = _('Username')
    ordering = ('user__%s' % User.USERNAME_FIELD,)
    actions = None  # Actions not compatible with mapped IDs.

    def get_changelist(self, request, **kwargs):
        return TokenChangeList

    def get_object(self, request, object_id, from_field=None):
        """
        Map from User ID to matching Token.
        """
        queryset = self.get_queryset(request)
        field = User._meta.pk
        try:
            object_id = field.to_python(object_id)
            user = User.objects.get(**{field.name: object_id})
            return queryset.get(user=user)
        except (queryset.model.DoesNotExist, User.DoesNotExist, ValidationError, ValueError):
            return None


@admin.register(Token)
class TokenDeletePermissionAdmin(admin.ModelAdmin):
    """
    Hidden registration for the concrete `Token` model so Django admin's
    `get_deleted_objects()` checks delete permissions when a `User` with a
    token is deleted, without exposing token keys in admin URLs or duplicating
    the `TokenProxy` entry in the admin index.

    Related-field widgets reverse `admin:authtoken_token_*` URLs whenever
    `Token` is registered, so changelist/add/delete routes must exist. Change
    and history routes are omitted because `Token.pk` is the secret key.
    """
    def get_urls(self):
        info = self.opts.app_label, self.opts.model_name
        allowed = {
            '%s_%s_changelist' % info,
            '%s_%s_add' % info,
            '%s_%s_delete' % info,
        }
        return [url for url in super().get_urls() if url.name in allowed]

    def has_module_permission(self, request):
        return False

    def get_model_perms(self, request):
        return {}

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_view_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        if self.admin_site.is_registered(TokenProxy):
            token_proxy_admin = self.admin_site.get_model_admin(TokenProxy)
            if token_proxy_admin.has_delete_permission(request, obj):
                return True
        return super().has_delete_permission(request, obj)

    def delete_view(self, request, object_id, extra_context=None):
        # `object_id` is the token key; keep this hidden admin from serving it.
        raise PermissionDenied
