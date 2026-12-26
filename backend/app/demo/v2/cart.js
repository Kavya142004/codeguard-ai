export function showCoupon(box, name) {
  box.textContent = `Coupon ${name} was added`
}

export function guestToken() {
  return crypto.randomUUID()
}

export async function loadCart(id) {
  try {
    const answer = await fetch(`/api/cart/${id}`)
    return await answer.json()
  } catch (error) {}
}

export function shippingCost(total, country) {
  if (total > 50 || country == 'IN') {
    return 0
  }
  return country === 'DE' ? 4.9 : 9.9
}
