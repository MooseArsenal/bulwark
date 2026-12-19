import { SignUp } from '@clerk/nextjs'

export default function SignUpPage() {
  return (
    <div className="flex min-h-screen items-center justify-center"
      style={{ background: '#DED6C0' }}>
      <SignUp />
    </div>
  )
}
