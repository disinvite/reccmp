import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.goto('aggregate.html');
});

test.describe('Aggregate report', () => {
  test('Show recomp is disabled', async ({ page }) => {
    // CLAUDE SAYS: Make sure the report loaded.
    await expect(page.locator('tr[data-address]')).toHaveCount(1);

    const checkbox = page.getByRole('checkbox', { name: /Show recomp/ });
    await expect(checkbox).toBeDisabled();
    await expect(checkbox).not.toBeChecked();
  });
});
