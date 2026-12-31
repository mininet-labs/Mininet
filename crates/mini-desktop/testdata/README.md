# Test clips

Generated test patterns with a sine tone; no recorded material.

```
F="-f lavfi -i testsrc2=s=64x48:r=10:d=1 -f lavfi -i sine=d=1:r=22050"
ffmpeg $F -c:v libx264 -crf 40 -bf 0 -pix_fmt yuv420p -c:a aac -b:a 16k -metadata location="+51.5000-000.1000/" clip-location.mov
ffmpeg $F -c:v libx264 -crf 40 -bf 0 -pix_fmt yuv420p -c:a aac -b:a 16k -movflags use_metadata_tags -metadata location="+51.5000-000.1000/" clip-location.mp4
ffmpeg $F -c:v libx264 -crf 40 -bf 2 -pix_fmt yuv420p -c:a aac -b:a 16k clip-bframes.mp4
ffmpeg -f lavfi -i "color=black:s=128x96:r=10:d=1,drawbox=0:0:64:48:white:fill" -c:v libx264 -crf 30 -pix_fmt yuv420p up.mp4
ffmpeg -display_rotation:v:0 -90 -i up.mp4 -c copy clip-sideways.mp4
ffmpeg -f lavfi -i testsrc2=s=128x96:r=10:d=1 -c:v libx265 -tag:v hvc1 -pix_fmt yuv420p10le clip-hevc.mp4
ffmpeg -f lavfi -i testsrc2=s=128x96:r=10:d=1 -c:v libx264 -bf 0 -pix_fmt yuv420p10le clip-10bit.mp4
ffmpeg -f lavfi -i testsrc2=s=64x48:r=10:d=1 -f lavfi -i sine=d=1:r=48000 -c:v libx264 -crf 40 -bf 0 -pix_fmt yuv420p -c:a ac3 -b:a 64k clip-ac3.mp4
ffmpeg -f lavfi -i testsrc2=s=32x24:r=2:d=1 two-frames.gif
ffmpeg -f lavfi -i testsrc2=s=32x24:r=2:d=1 -c:v libwebp_anim -lossless 1 -loop 0 two-frames.webp
```
