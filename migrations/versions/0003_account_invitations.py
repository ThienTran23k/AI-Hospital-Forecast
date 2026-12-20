# -*- coding: utf-8 -*-
"""0003 account invitations

Revision ID: 0003_account_invitations
Revises: 0002_seed_rbac
Create Date: 2026-11-21

T5 — Account Invitation & Activation (Manual Delivery, Proposal V3 đã duyệt):
- (a) Nới CHECK `ck_users_status` thêm 'pending_activation' — widening, mọi
  giá trị cũ hợp lệ, không dòng nào bị từ chối.
- (b) `users.activated_at TIMESTAMPTZ NULL` + backfill `activated_at = created_at`.
  Giả định đã xác minh (V3 §1): mọi tài khoản pre-T5 được tạo active (2 đường
  tạo duy nhất: create_user + init-admin, đều status='active'; CHECK cũ cấm
  trạng thái khác); `created_at` NOT NULL + server_default now(). Do đó
  "kích hoạt" của tài khoản pre-T5 trùng thời điểm tạo — dùng created_at,
  KHÔNG dùng last_login_at (đăng nhập cuối ≠ kích hoạt).
- (c) Bảng `account_activation_tokens` — mirror style 0001
  (password_reset_tokens): UUID PK client-uuid4, token_hash UNIQUE (sha256
  hex — không plaintext), FK users RESTRICT. Manual Delivery: `delivery_result`
  chỉ có nghĩa "link đã sinh và trao Admin", KHÔNG khẳng định người nhận đã
  nhận được. T7 (SMTP) sẽ dùng 'sent'/'failed'.
- (d) Partial unique index `uq_account_activation_tokens_one_pending_per_user`:
  tối đa MỘT token chưa used/chưa revoked mỗi user (chống 2 Admin issue đồng
  thời sinh 2 token sống). Issue mới PHẢI revoke mọi token chưa used/chưa
  revoked (kể cả đã hết hạn — index không biết TTL).

Downgrade: guard số user pending_activation chạy TRƯỚC MỌI thao tác
destructive — còn pending thì fail (không mất user); chỉ khi sạch mới drop
partial index → 2 index → bảng → activated_at → CHECK cũ. Downgrade xóa lịch
sử invitation (bảng token) + giá trị activated_at; KHÔNG ảnh hưởng users,
password_reset_tokens, audit_logs, sessions.
"""
import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = '0003_account_invitations'
down_revision = '0002_seed_rbac'
branch_labels = None
depends_on = None


def upgrade():
    conn = op.get_bind()
    current_user = conn.execute(sa.text("SELECT current_user")).scalar()
    current_db = conn.execute(sa.text("SELECT current_database()")).scalar()
    # Bằng chứng credential: migration phải chạy dưới hospital_migrate.
    print(f"[0003_account_invitations] current_user={current_user} db={current_db}")

    # (a) Nới CHECK users.status
    op.drop_constraint('ck_users_status', 'users', type_='check')
    op.create_check_constraint(
        'ck_users_status', 'users',
        "status IN ('active', 'disabled', 'locked', 'pending_activation')")

    # (b) activated_at + backfill (không hardcode số lượng — WHERE IS NULL)
    op.add_column('users', sa.Column('activated_at', sa.DateTime(timezone=True),
                                     nullable=True))
    backfilled = conn.execute(sa.text(
        "UPDATE users SET activated_at = created_at WHERE activated_at IS NULL"))
    print(f"[0003_account_invitations] backfill activated_at rows={backfilled.rowcount}")

    # (c) Bảng token kích hoạt
    op.create_table('account_activation_tokens',
    sa.Column('id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.BigInteger(), nullable=False),
    sa.Column('token_hash', sa.String(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_reason', sa.String(), nullable=True),
    sa.Column('delivery_attempts', sa.Integer(), nullable=False,
              server_default=sa.text('0')),
    sa.Column('delivery_result', sa.String(), nullable=False,
              server_default=sa.text("'manual'")),
    sa.Column('created_by', sa.BigInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'),
              nullable=False),
    sa.CheckConstraint(
        "delivery_result IN ('manual', 'sent', 'failed')",
        name='ck_account_activation_tokens_delivery_result'),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash')
    )
    op.create_index('ix_account_activation_tokens_user_id',
                    'account_activation_tokens', ['user_id'])
    op.create_index('ix_account_activation_tokens_created_at',
                    'account_activation_tokens', ['created_at'])
    # (d) Tối đa MỘT token sống mỗi user — protection tầng DB
    op.create_index('uq_account_activation_tokens_one_pending_per_user',
                    'account_activation_tokens', ['user_id'], unique=True,
                    postgresql_where=sa.text('used_at IS NULL AND revoked_at IS NULL'))


def downgrade():
    conn = op.get_bind()

    # (1) Đếm pending TRƯỚC TIÊN — fail trước mọi thao tác destructive
    pending = conn.execute(sa.text(
        "SELECT COUNT(*) FROM users WHERE status = 'pending_activation'")).scalar_one()
    if pending:
        raise RuntimeError(
            f"downgrade 0003 bị chặn: còn {pending} user status='pending_activation' — "
            "chuyển thủ công sang active/disabled rồi chạy lại downgrade. "
            "KHÔNG có dữ liệu nào bị xóa (transaction đã rollback).")

    # (2) Chỉ khi sạch mới destructive
    op.drop_index('uq_account_activation_tokens_one_pending_per_user',
                  table_name='account_activation_tokens')
    op.drop_index('ix_account_activation_tokens_created_at',
                  table_name='account_activation_tokens')
    op.drop_index('ix_account_activation_tokens_user_id',
                  table_name='account_activation_tokens')
    op.drop_table('account_activation_tokens')
    op.drop_column('users', 'activated_at')
    op.drop_constraint('ck_users_status', 'users', type_='check')
    op.create_check_constraint(
        'ck_users_status', 'users',
        "status IN ('active', 'disabled', 'locked')")
