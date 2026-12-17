import { NextResponse } from 'next/server'
import { admin } from '@/lib/db'

export async function GET() {
  const { data, error } = await admin.from('profiles').select('*')
  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ users: data })
}

export async function DELETE(req: Request) {
  const { id } = await req.json()
  await admin.from('profiles').delete().eq('id', id)
  return NextResponse.json({ ok: true })
}
