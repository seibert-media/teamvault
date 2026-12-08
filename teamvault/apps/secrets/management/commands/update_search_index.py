from django.core.management.base import BaseCommand

from ...models import Secret, search_vector


class Command(BaseCommand):
    help = 'Update search index'

    def handle(self, *args, **options):  # noqa: ARG002
        secrets_total = Secret.objects.count()
        Secret.objects.all().update(search_index=search_vector())
        self.stdout.write(self.style.SUCCESS(f'Finished updating search index for {secrets_total} objects.'))
