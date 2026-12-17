export async function searchInvoices(term: string, db: any) {
  const rows = await db.query(`select * from invoices where email like '%${term}%'`)
  return rows
}

export async function byId(id: string, db: any) {
  return db.query('select * from invoices where id = ' + id)
}
