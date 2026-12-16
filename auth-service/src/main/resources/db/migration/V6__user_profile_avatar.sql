-- V6: profile avatar. The image itself is a file on disk (profile.avatar-dir); the database keeps only the generated
-- file name (never a client-supplied one) and when it last changed, which clients use to refresh cached images.
ALTER TABLE `Users`
  ADD COLUMN `AvatarFileName` varchar(100) COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  ADD COLUMN `AvatarUpdatedAt` datetime(6) DEFAULT NULL;
