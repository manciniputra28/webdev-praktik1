import {
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { Role, SafeUser } from '../users/user.entity.js';
import { Dataset } from './dataset.entity.js';
import { CreateDatasetDto } from './dto/create-dataset.dto.js';

@Injectable()
export class DatasetsService {
  private readonly datasets = new Map<string, Dataset>();

  create(ownerId: string, dto: CreateDatasetDto): Dataset {
    const dataset: Dataset = {
      id: randomUUID(),
      title: dto.title,
      description: dto.description ?? '',
      ownerId,
      createdAt: new Date(),
    };
    this.datasets.set(dataset.id, dataset);
    return dataset;
  }

  findAll(): Dataset[] {
    return Array.from(this.datasets.values());
  }

  findOneForUser(id: string, user: SafeUser): Dataset {
    const dataset = this.datasets.get(id);
    if (!dataset) {
      throw new NotFoundException(`Dataset ${id} not found`);
    }

    if (dataset.ownerId !== user.id && user.role !== Role.ADMIN) {
      throw new ForbiddenException('You do not own this dataset');
    }

    return dataset;
  }
}
