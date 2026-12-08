from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from teamvault.apps.secrets.models import DESCRIPTION_MAX_LENGTH, Secret
from ..utils import COMMON_OVERRIDES, make_user, new_secret

OVERSIZED_DESCRIPTION = ' '.join(f'word{number}' for number in range(200_000))


@override_settings(**COMMON_OVERRIDES)
class DescriptionLimitTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = make_user('owner')
        cls.secret = new_secret(cls.owner, name='described')

    def test_model_validation_rejects_a_description_above_the_limit(self):
        self.secret.description = 'x' * (DESCRIPTION_MAX_LENGTH + 1)

        with self.assertRaises(ValidationError) as raised:
            self.secret.full_clean()

        self.assertIn('description', raised.exception.message_dict)

    def test_model_validation_accepts_a_description_at_the_limit(self):
        self.secret.description = 'x' * DESCRIPTION_MAX_LENGTH
        self.secret.full_clean()

    def test_api_rejects_a_description_above_the_limit(self):
        api_client = APIClient()
        api_client.force_authenticate(user=self.owner)

        response = api_client.patch(
            reverse('api.secret_detail', args=[self.secret.hashid]),
            {'description': 'x' * (DESCRIPTION_MAX_LENGTH + 1)},
            format='json',
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST, getattr(response, 'data', None))
        self.assertIn('description', response.data)

    def test_index_update_survives_a_stored_oversized_description(self):
        Secret.objects.filter(pk=self.secret.pk).update(description=OVERSIZED_DESCRIPTION)
        call_command('update_search_index', verbosity=0)
        self.assertTrue(Secret.objects.filter(pk=self.secret.pk, search_index='word1').exists())

    def test_saving_survives_a_stored_oversized_description(self):
        Secret.objects.filter(pk=self.secret.pk).update(description=OVERSIZED_DESCRIPTION)
        self.secret.refresh_from_db()
        self.secret.save()
        self.assertTrue(Secret.objects.filter(pk=self.secret.pk, search_index='described').exists())
