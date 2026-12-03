import { IsNotEmpty, IsOptional, IsString, MaxLength } from 'class-validator';

export class CreateDatasetDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(150)
  title!: string;

  @IsString()
  @IsOptional()
  @MaxLength(500)
  description?: string;
}
