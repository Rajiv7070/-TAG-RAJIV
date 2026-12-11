# Tag Rajiv Shop

## Run locally

Use Node.js (not Django):

```powershell
npm start
```

Open `http://localhost:3000`.

## Customer booking

Customers can place an order online from the shop cart. The order is saved in SQLite and the customer receives an order ID; WhatsApp confirmation is optional. Orders remain pending until the shop confirms them. Customers can check status at `/track` using the order ID or mobile number.

Checkout supports cash on delivery and manual UPI. UPI opens a payment link for the order amount, but the transfer is not automatically verified. The order remains payment-pending until the administrator verifies the transaction and marks it received in the dashboard. No payment gateway is connected. Set `SHOP_UPI_ID` before starting the server to override the configured shop UPI ID.

Customers can open **Customer Bills** with their order ID and mobile number to view an itemized bill, print it, or download it as a PDF. The bill shows item quantities and rates, delivery charge, total payable, and payment status.

## Staff access

Set these environment variables before starting the server. Use private values and do not commit them:

- `ADMIN_PIN` — initial administrator password used only when the database has no admin credential yet (the legacy default is `1234`; replace it).
- `ADMIN_SESSION_SECRET` — long, random signing secret. Keep it stable between restarts so active sessions remain valid.
- `DELIVERY_AGENT_PINS` — optional legacy JSON mapping of agent names to PINs. Prefer the local setup command below, which stores salted hashes in SQLite.

Administrator and delivery-agent sessions are separate. Agents can see only orders assigned to their account and may mark them out for delivery or delivered. The administrator retains order assignment, products, reports, and exports.

In the shop admin panel, you can set a percentage discount and upload or remove a product photo. Photos are resized in the browser and saved with product data in SQLite; discounted prices are used in the cart and checkout.

To configure or replace all agent PINs, stop the server and run `node set-delivery-agent-pins.js` in the project folder. Enter a different 6-12 digit PIN twice for each agent when prompted; input is hidden. Restart the server with `node server.js`. If the server uses `SHOP_DB_PATH`, set that same variable before running the setup command.

After signing in, use **Change password** in the admin dashboard. New passwords must be 8-128 characters; they are stored as salted scrypt hashes in SQLite and remain active after server restarts. The `ADMIN_PIN` environment variable does not overwrite a password already saved in the database.

If the current password is forgotten, stop the server and run `node reset-admin-password.js` in the project folder. Enter and confirm the new password in the terminal; input is hidden. Start the server again with `npm start`, then sign in using the new password. If the server uses `SHOP_DB_PATH`, set that same variable before running the reset command.

## Live delivery map

An agent must sign in on `/agent` and explicitly start location sharing. The browser asks for location permission; use `localhost` or serve the app over HTTPS on mobile devices. The administrator map refreshes every 15 seconds and only displays coordinates updated within the last two minutes. Agents can stop sharing at any time; signing out clears their latest saved location.
