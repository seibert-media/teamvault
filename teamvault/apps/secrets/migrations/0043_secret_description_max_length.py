import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('secrets', '0042_rehash_revision_fingerprints'),
    ]

    operations = [
        migrations.AlterField(
            model_name='secret',
            name='description',
            field=models.TextField(
                blank=True,
                help_text='Further information on the secret.',
                null=True,
                validators=[django.core.validators.MaxLengthValidator(50000)],
            ),
        ),
    ]
