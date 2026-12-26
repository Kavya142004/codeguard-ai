export function showCoupon(box, name) {
  box.innerHTML = `Coupon <b>${name}</b> was added`
}

export function guestToken() {
  const token = Math.random().toString(36).slice(2)
  return token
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
